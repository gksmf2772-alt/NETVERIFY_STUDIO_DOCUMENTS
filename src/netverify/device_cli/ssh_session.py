"""Bounded AsyncSSH shell/exec sessions for network-device CLIs.

This module owns CLI interaction only. Host identity policy and SSH algorithm
hardening remain independently verdictable capabilities, but an explicit trust
source and exact algorithm policy are required before credentials are sent.
"""

from __future__ import annotations

import asyncio
import codecs
import hashlib
import math
import re
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Any, Protocol

import asyncssh

from netverify.security import SecretValue

from .hardening import (
    DEFAULT_CLI_PROMPT_GUARD_POLICY,
    DEFAULT_CLI_SSH_ALGORITHM_POLICY,
    CliPromptGuardError,
    CliPromptGuardPolicy,
    CliPromptMatcher,
    CliSshAlgorithmPolicy,
    CliSshHardeningError,
)
from .jump import (
    CLI_SSH_JUMP_RESULT_KEY,
    CliSshHopProvenance,
    CliSshJumpError,
    CliSshJumpEvidence,
    CliSshJumpPolicy,
    CliSshRouteKind,
    CliSshRouteRole,
    resolve_cli_ssh_jump,
)
from .trust import (
    CliHostTrustError,
    CliHostTrustMode,
    CliHostTrustPolicy,
    ResolvedCliHostTrust,
    resolve_cli_host_trust,
)

_ANSI_ESCAPE = re.compile(rb"\x1b(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")
_ALLOWED_ENCODINGS = frozenset({"ascii", "cp949", "euc-kr", "iso8859-1", "utf-8"})
CLI_SSH_SESSION_RESULT_KEY = "cli.ssh.session"


class CliSshError(RuntimeError):
    """Stable CLI SSH error which never retains credential-bearing causes."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


class CliChannelMode(str, Enum):
    SHELL = "shell"
    EXEC = "exec"


class CliTranscriptDirection(str, Enum):
    CLIENT_TO_SERVER = "client-to-server"
    SERVER_TO_CLIENT = "server-to-client"


@dataclass(frozen=True, slots=True)
class CliSshCapabilities:
    """Separately declared authentication and channel capabilities."""

    password_auth: bool
    public_key_auth: bool
    keyboard_interactive_auth: bool
    shell: bool
    exec: bool

    def __post_init__(self) -> None:
        values = (
            self.password_auth,
            self.public_key_auth,
            self.keyboard_interactive_auth,
            self.shell,
            self.exec,
        )
        if any(not isinstance(value, bool) for value in values):
            raise TypeError("CLI SSH capability flags must be booleans")
        if not any(values[:3]):
            raise ValueError("At least one CLI SSH authentication capability is required")
        if not any(values[3:]):
            raise ValueError("At least one CLI SSH channel capability is required")


DEFAULT_CLI_SSH_CAPABILITIES = CliSshCapabilities(
    password_auth=True,
    public_key_auth=True,
    keyboard_interactive_auth=True,
    shell=True,
    exec=True,
)


@dataclass(frozen=True, slots=True)
class DeviceCliProfile:
    """Device-specific PTY, prompt, paging, echo, privilege and encoding rules."""

    profile_id: str
    prompt_pattern: str
    privileged_prompt_pattern: str | None = None
    privilege_command: str | None = None
    privilege_password_prompt: str | None = None
    paging_markers: tuple[str, ...] = ("--More--",)
    paging_response: bytes = b" "
    encoding: str = "utf-8"
    pty_type: str = "xterm"
    pty_width: int = 160
    pty_height: int = 48
    command_echo: bool = True
    line_ending: bytes = b"\n"
    banner_max_bytes: int = 65_536
    command_max_bytes: int = 4_096
    output_max_bytes: int = 1_048_576
    read_chunk_bytes: int = 8_192
    max_pages: int = 1_024
    shell_open_timeout_seconds: float = 15.0
    command_timeout_seconds: float = 30.0
    read_timeout_seconds: float = 10.0
    prompt_guard: CliPromptGuardPolicy = DEFAULT_CLI_PROMPT_GUARD_POLICY
    _prompt: CliPromptMatcher = field(init=False, repr=False, compare=False)
    _privileged_prompt: CliPromptMatcher | None = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not self.profile_id.strip():
            raise ValueError("CLI profile_id is required")
        if not isinstance(self.prompt_guard, CliPromptGuardPolicy):
            raise TypeError("CLI prompt_guard must be CliPromptGuardPolicy")
        canonical_encoding = codecs.lookup(self.encoding).name
        if canonical_encoding not in _ALLOWED_ENCODINGS:
            raise ValueError("CLI profile encoding is not allowlisted")
        object.__setattr__(self, "encoding", canonical_encoding)
        if not self.pty_type.strip() or len(self.pty_type) > 64:
            raise ValueError("CLI PTY type is invalid")
        if not 1 <= self.pty_width <= 1_000 or not 1 <= self.pty_height <= 1_000:
            raise ValueError("CLI PTY dimensions are invalid")
        if not isinstance(self.command_echo, bool):
            raise TypeError("CLI command_echo must be a boolean")
        if self.line_ending not in (b"\n", b"\r", b"\r\n"):
            raise ValueError("CLI line ending must be CR, LF, or CRLF")
        for label, value, upper in (
            ("banner_max_bytes", self.banner_max_bytes, 4_194_304),
            ("command_max_bytes", self.command_max_bytes, 65_536),
            ("output_max_bytes", self.output_max_bytes, 67_108_864),
            ("read_chunk_bytes", self.read_chunk_bytes, 65_536),
            ("max_pages", self.max_pages, 65_536),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= upper:
                raise ValueError(f"CLI {label} is outside its hard bounds")
        for timeout in (
            self.shell_open_timeout_seconds,
            self.command_timeout_seconds,
            self.read_timeout_seconds,
        ):
            if (
                isinstance(timeout, bool)
                or not isinstance(timeout, int | float)
                or not math.isfinite(timeout)
                or timeout <= 0
                or timeout > 3_600
            ):
                raise ValueError("CLI timeouts must be finite and within one hour")
        if not self.paging_markers or any(
            not marker or len(marker) > 128 for marker in self.paging_markers
        ):
            raise ValueError("CLI paging markers must be non-empty and bounded")
        if len(set(self.paging_markers)) != len(self.paging_markers):
            raise ValueError("CLI paging markers cannot contain duplicates")
        if not self.paging_response or len(self.paging_response) > 16:
            raise ValueError("CLI paging response must contain 1 to 16 bytes")
        if self.privilege_command is None:
            if (
                self.privileged_prompt_pattern is not None
                or self.privilege_password_prompt is not None
            ):
                raise ValueError("Privilege prompt settings require privilege_command")
        elif self.privileged_prompt_pattern is None:
            raise ValueError("Privilege command requires privileged_prompt_pattern")
        if self.privilege_password_prompt is not None and not self.privilege_password_prompt:
            raise ValueError("Privilege password prompt cannot be empty")
        object.__setattr__(self, "_prompt", self.prompt_guard.compile(self.prompt_pattern))
        object.__setattr__(
            self,
            "_privileged_prompt",
            None
            if self.privileged_prompt_pattern is None
            else self.prompt_guard.compile(self.privileged_prompt_pattern),
        )

    def encode(self, value: str) -> bytes:
        try:
            return value.encode(self.encoding)
        except UnicodeEncodeError:
            raise CliSshError(
                "CLI_COMMAND_ENCODING_INVALID",
                "The CLI command cannot be represented in the profile encoding.",
            ) from None

    def matches_prompt(self, text: str, *, privileged: bool = False) -> bool:
        pattern = self._privileged_prompt if privileged else self._prompt
        return pattern is not None and pattern.matches(text)


@dataclass(frozen=True, slots=True)
class CliSshEndpoint:
    endpoint_id: str
    remote_host: str
    remote_port: int
    credential_ref: str
    trust: CliHostTrustPolicy
    capabilities: CliSshCapabilities = DEFAULT_CLI_SSH_CAPABILITIES
    connect_timeout_seconds: float = 10.0
    login_timeout_seconds: float = 30.0
    algorithm_policy: CliSshAlgorithmPolicy = DEFAULT_CLI_SSH_ALGORITHM_POLICY

    def __post_init__(self) -> None:
        if not self.endpoint_id.strip() or not self.remote_host.strip():
            raise ValueError("CLI SSH endpoint identity and host are required")
        if not self.credential_ref.strip():
            raise ValueError("CLI SSH credential_ref is required")
        if isinstance(self.remote_port, bool) or not 1 <= self.remote_port <= 65_535:
            raise ValueError("CLI SSH remote_port is invalid")
        for timeout in (self.connect_timeout_seconds, self.login_timeout_seconds):
            if (
                isinstance(timeout, bool)
                or not isinstance(timeout, int | float)
                or not math.isfinite(timeout)
                or timeout <= 0
                or timeout > 3_600
            ):
                raise ValueError("CLI SSH timeouts must be finite and within one hour")


@dataclass(frozen=True, slots=True)
class CliPasswordCredential:
    username: str
    password: SecretValue

    def __post_init__(self) -> None:
        if not self.username.strip():
            raise ValueError("CLI SSH username is required")

    def clear(self) -> None:
        self.password.clear()


@dataclass(frozen=True, slots=True)
class CliPrivateKeyCredential:
    username: str
    private_key: SecretValue
    passphrase: SecretValue | None = None

    def __post_init__(self) -> None:
        if not self.username.strip():
            raise ValueError("CLI SSH username is required")

    def clear(self) -> None:
        self.private_key.clear()
        if self.passphrase is not None:
            self.passphrase.clear()


@dataclass(frozen=True, slots=True)
class CliKeyboardInteractiveCredential:
    username: str
    responses: tuple[SecretValue, ...]

    def __post_init__(self) -> None:
        if not self.username.strip():
            raise ValueError("CLI SSH username is required")
        if not self.responses or len(self.responses) > 8:
            raise ValueError("CLI keyboard-interactive responses must contain 1 to 8 values")

    def clear(self) -> None:
        for response in self.responses:
            response.clear()


type CliSshCredential = (
    CliPasswordCredential | CliPrivateKeyCredential | CliKeyboardInteractiveCredential
)


class CliSshCredentialResolver(Protocol):
    async def resolve(self, credential_ref: str) -> CliSshCredential:
        """Return one credential owned by the current connection attempt."""


type AsyncSshConnector = Callable[..., Awaitable[Any]]


@dataclass(frozen=True, slots=True)
class CliTranscriptEvent:
    sequence: int
    timestamp_ns: int
    direction: CliTranscriptDirection
    channel_mode: CliChannelMode
    endpoint_id: str
    route_role: CliSshRouteRole
    data: bytes


@dataclass(frozen=True, slots=True)
class CliTranscript:
    endpoint_id: str
    profile_id: str
    events: tuple[CliTranscriptEvent, ...]
    raw_ansi_stream: bytes
    normalized_output: str
    omitted_secret_input_count: int
    route_kind: CliSshRouteKind
    jump_endpoint_id: str | None
    target_event_count: int
    jump_event_count: int
    secret_input_event_count: int = 0

    @property
    def raw_sha256(self) -> str:
        return hashlib.sha256(self.raw_ansi_stream).hexdigest()


@dataclass(frozen=True, slots=True)
class CliSshSessionEvidence:
    endpoint_id: str
    remote_host: str
    remote_port: int
    username: str
    auth_method: str
    trust_mode: CliHostTrustMode
    trust_policy_id: str
    trust_policy_sha256: str
    algorithm_policy_id: str
    algorithm_policy_version: int
    algorithm_policy_sha256: str
    prompt_guard_policy_id: str
    prompt_guard_policy_version: int
    prompt_guard_policy_sha256: str
    server_host_key_fingerprint: str
    server_host_key_type: str
    send_cipher: str
    recv_cipher: str
    send_mac: str
    recv_mac: str
    result_key: str = CLI_SSH_SESSION_RESULT_KEY
    route_kind: CliSshRouteKind = CliSshRouteKind.DIRECT
    jump_evidence: CliSshJumpEvidence | None = None


@dataclass(frozen=True, slots=True)
class CliCommandResult:
    channel_mode: CliChannelMode
    command: str
    raw_output: bytes
    normalized_output: str
    exit_status: int | None
    final_prompt: str | None
    page_count: int


class _CliSshClient(asyncssh.SSHClient):
    def __init__(self, trust: ResolvedCliHostTrust, responses: tuple[str, ...]) -> None:
        self._trust = trust
        self._responses = responses

    def validate_host_public_key(
        self,
        host: str,
        addr: str,
        port: int,
        key: asyncssh.SSHKey,
    ) -> bool:
        return self._trust.validate_host_public_key(host, addr, port, key)

    def validate_host_ca_key(
        self,
        host: str,
        addr: str,
        port: int,
        key: asyncssh.SSHKey,
    ) -> bool:
        return self._trust.validate_host_ca_key(host, addr, port, key)

    def kbdint_challenge_received(
        self,
        name: str,
        instructions: str,
        lang: str,
        prompts: Sequence[tuple[str, bool]],
    ) -> Sequence[str] | None:
        del name, instructions, lang
        if len(prompts) != len(self._responses) or any(echo for _, echo in prompts):
            return None
        return self._responses

    def clear(self) -> None:
        self._responses = ()


def _auth_method(credential: CliSshCredential) -> str:
    if isinstance(credential, CliPasswordCredential):
        return "password"
    if isinstance(credential, CliPrivateKeyCredential):
        return "publickey"
    return "keyboard-interactive"


def _credential_options(
    credential: CliSshCredential,
) -> tuple[dict[str, object], tuple[str, ...]]:
    common: dict[str, object] = {
        "agent_path": None,
        "gss_auth": False,
        "gss_kex": False,
        "host_based_auth": False,
    }
    if isinstance(credential, CliPasswordCredential):
        try:
            password = credential.password.reveal_bytes().decode("utf-8")
        except UnicodeDecodeError:
            raise CliSshError(
                "CLI_SSH_CREDENTIAL_ENCODING_INVALID",
                "CLI SSH password credentials must be valid UTF-8.",
            ) from None
        return (
            {
                **common,
                "username": credential.username,
                "password": password,
                "client_keys": [],
                "password_auth": True,
                "public_key_auth": False,
                "kbdint_auth": False,
                "preferred_auth": ("password",),
            },
            (),
        )
    if isinstance(credential, CliPrivateKeyCredential):
        return (
            {
                **common,
                "username": credential.username,
                "password": None,
                "client_keys": [credential.private_key.reveal_bytes()],
                "passphrase": None
                if credential.passphrase is None
                else credential.passphrase.reveal_bytes(),
                "password_auth": False,
                "public_key_auth": True,
                "kbdint_auth": False,
                "preferred_auth": ("publickey",),
            },
            (),
        )
    responses: list[str] = []
    try:
        for response in credential.responses:
            responses.append(response.reveal_bytes().decode("utf-8"))
    except UnicodeDecodeError:
        raise CliSshError(
            "CLI_SSH_CREDENTIAL_ENCODING_INVALID",
            "CLI keyboard-interactive responses must be valid UTF-8.",
        ) from None
    return (
        {
            **common,
            "username": credential.username,
            "password": None,
            "client_keys": [],
            "password_auth": False,
            "public_key_auth": False,
            "kbdint_auth": True,
            "preferred_auth": ("keyboard-interactive",),
        },
        tuple(responses),
    )


def _trust_options(
    trust: ResolvedCliHostTrust,
    responses: tuple[str, ...],
    client_holder: list[_CliSshClient],
) -> dict[str, object]:
    def client_factory() -> _CliSshClient:
        client = _CliSshClient(trust, responses)
        client_holder.append(client)
        return client

    return {"client_factory": client_factory, "known_hosts": trust.known_hosts}


def _connect_error(cause: Exception) -> CliSshError:
    if isinstance(cause, asyncssh.HostKeyNotVerifiable):
        return CliSshError(
            "CLI_SSH_HOST_KEY_REJECTED", "The CLI SSH server host key was not trusted."
        )
    if isinstance(cause, asyncssh.PermissionDenied):
        return CliSshError("CLI_SSH_AUTH_FAILED", "CLI SSH authentication failed.")
    if isinstance(cause, asyncssh.KeyExchangeFailed):
        return CliSshError(
            "CLI_SSH_ALGORITHM_NEGOTIATION_FAILED",
            "The CLI SSH peer did not match the exact algorithm policy.",
        )
    return CliSshError("CLI_SSH_CONNECT_FAILED", "The CLI SSH connection failed.")


def _clean_text(data: bytes, encoding: str) -> str:
    text = _ANSI_ESCAPE.sub(b"", data).decode(encoding, errors="replace")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    output: list[str] = []
    for character in text:
        if character == "\b":
            if output and output[-1] != "\n":
                output.pop()
        elif character in ("\n", "\t") or ord(character) >= 32:
            output.append(character)
    return "".join(output)


class CliSshSession:
    """One authenticated connection with independently available shell and exec channels."""

    def __init__(
        self,
        connection: Any,
        endpoint: CliSshEndpoint,
        profile: DeviceCliProfile,
        evidence: CliSshSessionEvidence,
        *,
        parent_connections: tuple[Any, ...] = (),
        jump_endpoint_id: str | None = None,
    ) -> None:
        self._connection = connection
        self._endpoint = endpoint
        self._profile = profile
        self._evidence = evidence
        self._parent_connections = parent_connections
        self._jump_endpoint_id = jump_endpoint_id
        self._events: list[CliTranscriptEvent] = []
        self._server_stream = bytearray()
        self._omitted_secret_inputs = 0
        self._shell_process: Any | None = None
        self._banner = ""
        self._privileged = False
        self._closed = False

    @classmethod
    async def connect(
        cls,
        endpoint: CliSshEndpoint,
        profile: DeviceCliProfile,
        credential_resolver: CliSshCredentialResolver,
        *,
        connector: AsyncSshConnector = asyncssh.connect,
    ) -> CliSshSession:
        connection, evidence = await cls._connect_authenticated(
            endpoint,
            profile,
            credential_resolver,
            connector=connector,
        )
        return cls(connection, endpoint, profile, evidence)

    @classmethod
    async def connect_via_jump(
        cls,
        target_endpoint: CliSshEndpoint,
        profile: DeviceCliProfile,
        target_credential_resolver: CliSshCredentialResolver,
        *,
        jump_endpoint: CliSshEndpoint,
        jump_credential_resolver: CliSshCredentialResolver,
        jump_policy: CliSshJumpPolicy,
        connector: AsyncSshConnector = asyncssh.connect,
    ) -> CliSshSession:
        """Open target SSH only through one approved and authenticated jump connection."""

        try:
            route = resolve_cli_ssh_jump(
                jump_policy,
                jump_endpoint_id=jump_endpoint.endpoint_id,
                jump_host=jump_endpoint.remote_host,
                jump_port=jump_endpoint.remote_port,
                target_endpoint_id=target_endpoint.endpoint_id,
                target_host=target_endpoint.remote_host,
                target_port=target_endpoint.remote_port,
            )
        except CliSshJumpError as error:
            raise CliSshError(error.code, str(error)) from None
        jump_connection: Any | None = None
        target_connection: Any | None = None
        try:
            jump_connection, jump_connection_evidence = await cls._connect_authenticated(
                jump_endpoint,
                profile,
                jump_credential_resolver,
                connector=connector,
            )
            target_connection, target_connection_evidence = await cls._connect_authenticated(
                target_endpoint,
                profile,
                target_credential_resolver,
                connector=connector,
                connector_options={"tunnel": jump_connection},
            )
            jump_evidence = CliSshJumpEvidence(
                result_key=CLI_SSH_JUMP_RESULT_KEY,
                route_kind=CliSshRouteKind.ONE_HOP,
                policy_id=route.policy_id,
                policy_version=route.policy_version,
                policy_sha256=route.policy_sha256,
                approval_id=route.approval_id,
                hop_count=route.hop_count,
                direct_fallback_allowed=route.direct_fallback_allowed,
                jump=cls._hop_provenance(jump_connection_evidence, CliSshRouteRole.JUMP),
                target=cls._hop_provenance(target_connection_evidence, CliSshRouteRole.TARGET),
            )
            session_evidence = replace(
                target_connection_evidence,
                route_kind=CliSshRouteKind.ONE_HOP,
                jump_evidence=jump_evidence,
            )
            return cls(
                target_connection,
                target_endpoint,
                profile,
                session_evidence,
                parent_connections=(jump_connection,),
                jump_endpoint_id=jump_endpoint.endpoint_id,
            )
        except asyncio.CancelledError:
            if target_connection is not None:
                await cls._close_connection_safely(target_connection)
            if jump_connection is not None:
                await cls._close_connection_safely(jump_connection)
            raise
        except Exception:
            if target_connection is not None:
                await cls._close_connection_safely(target_connection)
            if jump_connection is not None:
                await cls._close_connection_safely(jump_connection)
            raise

    @classmethod
    async def _connect_authenticated(
        cls,
        endpoint: CliSshEndpoint,
        profile: DeviceCliProfile,
        credential_resolver: CliSshCredentialResolver,
        *,
        connector: AsyncSshConnector,
        connector_options: dict[str, object] | None = None,
    ) -> tuple[Any, CliSshSessionEvidence]:
        try:
            resolved_trust = resolve_cli_host_trust(
                endpoint.trust,
                endpoint_id=endpoint.endpoint_id,
                remote_host=endpoint.remote_host,
                remote_port=endpoint.remote_port,
            )
        except CliHostTrustError as error:
            raise CliSshError(error.code, str(error)) from None
        try:
            credential = await credential_resolver.resolve(endpoint.credential_ref)
        except asyncio.CancelledError:
            raise
        except Exception:
            raise CliSshError(
                "CLI_SSH_CREDENTIAL_RESOLUTION_FAILED",
                "The CLI SSH credential reference could not be resolved.",
            ) from None
        if not isinstance(
            credential,
            CliPasswordCredential | CliPrivateKeyCredential | CliKeyboardInteractiveCredential,
        ):
            raise CliSshError(
                "CLI_SSH_CREDENTIAL_TYPE_UNSUPPORTED",
                "The resolved CLI SSH credential type is unsupported.",
            )
        method = _auth_method(credential)
        enabled = {
            "password": endpoint.capabilities.password_auth,
            "publickey": endpoint.capabilities.public_key_auth,
            "keyboard-interactive": endpoint.capabilities.keyboard_interactive_auth,
        }[method]
        if not enabled:
            credential.clear()
            raise CliSshError(
                "CLI_SSH_AUTH_CAPABILITY_DISABLED",
                "The resolved credential authentication method is disabled.",
            )
        expected_username = credential.username
        policy = endpoint.algorithm_policy
        clients: list[_CliSshClient] = []
        options: dict[str, object] = {
            "config": None,
            "connect_timeout": endpoint.connect_timeout_seconds,
            "login_timeout": endpoint.login_timeout_seconds,
            "kex_algs": policy.kex_algorithms,
            "server_host_key_algs": policy.host_key_algorithms,
            "encryption_algs": policy.encryption_algorithms,
            "mac_algs": policy.mac_algorithms,
            "compression_algs": ("none",),
            "tcp_keepalive": False,
            "keepalive_interval": 0,
            "disable_trivial_auth": True,
        }
        if connector_options is not None:
            if set(connector_options) != {"tunnel"}:
                credential.clear()
                raise CliSshError(
                    "CLI_SSH_CONNECT_OPTIONS_INVALID",
                    "Only an internally approved tunnel option may extend SSH connect.",
                )
            options.update(connector_options)
        try:
            auth_options, responses = _credential_options(credential)
            options.update(auth_options)
            options.update(_trust_options(resolved_trust, responses, clients))
            connection = await connector(endpoint.remote_host, endpoint.remote_port, **options)
        except asyncio.CancelledError:
            raise
        except CliSshError:
            raise
        except Exception as cause:
            raise _connect_error(cause) from None
        finally:
            credential.clear()
            options.clear()
            for client in clients:
                client.clear()
        try:
            evidence = cls._connection_evidence(
                connection,
                endpoint,
                profile,
                resolved_trust,
                expected_username,
                method,
            )
        except Exception:
            connection.close()
            await connection.wait_closed()
            raise
        return connection, evidence

    @staticmethod
    def _hop_provenance(
        evidence: CliSshSessionEvidence,
        role: CliSshRouteRole,
    ) -> CliSshHopProvenance:
        return CliSshHopProvenance(
            role=role,
            endpoint_id=evidence.endpoint_id,
            remote_host=evidence.remote_host,
            remote_port=evidence.remote_port,
            username=evidence.username,
            auth_method=evidence.auth_method,
            host_key_fingerprint=evidence.server_host_key_fingerprint,
            host_key_type=evidence.server_host_key_type,
            trust_mode=evidence.trust_mode.value,
            trust_policy_id=evidence.trust_policy_id,
            trust_policy_sha256=evidence.trust_policy_sha256,
            algorithm_policy_id=evidence.algorithm_policy_id,
            algorithm_policy_version=evidence.algorithm_policy_version,
            algorithm_policy_sha256=evidence.algorithm_policy_sha256,
            send_cipher=evidence.send_cipher,
            recv_cipher=evidence.recv_cipher,
            send_mac=evidence.send_mac,
            recv_mac=evidence.recv_mac,
        )

    @staticmethod
    async def _close_connection_safely(connection: Any) -> None:
        try:
            connection.close()
            await connection.wait_closed()
        except asyncio.CancelledError:
            raise
        except Exception:
            return

    @staticmethod
    def _connection_evidence(
        connection: Any,
        endpoint: CliSshEndpoint,
        profile: DeviceCliProfile,
        trust: ResolvedCliHostTrust,
        expected_username: str,
        auth_method: str,
    ) -> CliSshSessionEvidence:
        key = connection.get_server_host_key()
        username = connection.get_extra_info("username")
        if key is None or username != expected_username:
            raise CliSshError(
                "CLI_SSH_NEGOTIATION_EVIDENCE_MISSING",
                "The authenticated CLI SSH connection returned incomplete evidence.",
            )
        fingerprint = key.get_fingerprint("sha256")
        values = (
            connection.get_extra_info("send_cipher"),
            connection.get_extra_info("recv_cipher"),
            connection.get_extra_info("send_mac"),
            connection.get_extra_info("recv_mac"),
        )
        if any(not isinstance(value, str) for value in values):
            raise CliSshError(
                "CLI_SSH_NEGOTIATION_EVIDENCE_MISSING",
                "The CLI SSH connection returned incomplete algorithm evidence.",
            )
        try:
            endpoint.algorithm_policy.verify_negotiated(
                host_key_algorithm=key.get_algorithm(),
                send_cipher=values[0],
                recv_cipher=values[1],
                send_mac=values[2],
                recv_mac=values[3],
            )
        except CliSshHardeningError as error:
            raise CliSshError(error.code, str(error)) from None
        return CliSshSessionEvidence(
            endpoint_id=endpoint.endpoint_id,
            remote_host=endpoint.remote_host,
            remote_port=endpoint.remote_port,
            username=expected_username,
            auth_method=auth_method,
            trust_mode=trust.mode,
            trust_policy_id=trust.policy_id,
            trust_policy_sha256=trust.policy_sha256,
            algorithm_policy_id=endpoint.algorithm_policy.policy_id,
            algorithm_policy_version=endpoint.algorithm_policy.version,
            algorithm_policy_sha256=endpoint.algorithm_policy.sha256,
            prompt_guard_policy_id=profile.prompt_guard.policy_id,
            prompt_guard_policy_version=profile.prompt_guard.version,
            prompt_guard_policy_sha256=profile.prompt_guard.sha256,
            server_host_key_fingerprint=fingerprint,
            server_host_key_type=key.get_algorithm(),
            send_cipher=values[0],
            recv_cipher=values[1],
            send_mac=values[2],
            recv_mac=values[3],
        )

    @property
    def evidence(self) -> CliSshSessionEvidence:
        return self._evidence

    async def open_sftp_client(self) -> Any:
        """Open an SFTP subsystem on this already authenticated SSH connection."""

        if self._closed:
            raise CliSshError("CLI_SSH_SESSION_CLOSED", "The CLI SSH session is closed.")
        try:
            return await self._connection.start_sftp_client()
        except asyncio.CancelledError:
            raise
        except Exception as cause:
            raise CliSshError(
                "CLI_SSH_SFTP_OPEN_FAILED",
                "The authenticated SSH peer could not open the SFTP subsystem.",
            ) from cause

    @property
    def banner(self) -> str:
        return self._banner

    @property
    def transcript(self) -> CliTranscript:
        raw = bytes(self._server_stream)
        return CliTranscript(
            endpoint_id=self._endpoint.endpoint_id,
            profile_id=self._profile.profile_id,
            events=tuple(self._events),
            raw_ansi_stream=raw,
            normalized_output=_clean_text(raw, self._profile.encoding),
            omitted_secret_input_count=self._omitted_secret_inputs,
            route_kind=self._evidence.route_kind,
            jump_endpoint_id=self._jump_endpoint_id,
            target_event_count=len(self._events),
            jump_event_count=0,
        )

    def _record(
        self,
        direction: CliTranscriptDirection,
        mode: CliChannelMode,
        data: bytes,
    ) -> None:
        self._events.append(
            CliTranscriptEvent(
                sequence=len(self._events),
                timestamp_ns=time.time_ns(),
                direction=direction,
                channel_mode=mode,
                endpoint_id=self._endpoint.endpoint_id,
                route_role=CliSshRouteRole.TARGET,
                data=data,
            )
        )
        if direction is CliTranscriptDirection.SERVER_TO_CLIENT:
            self._server_stream.extend(data)

    def _validate_command(self, command: str) -> bytes:
        if not isinstance(command, str):
            raise TypeError("CLI commands must be plain strings, never SecretValue")
        if not command or "\x00" in command or "\r" in command or "\n" in command:
            raise ValueError("CLI command must be one non-empty line")
        encoded = self._profile.encode(command)
        if len(encoded) > self._profile.command_max_bytes:
            raise ValueError("CLI command exceeds the profile byte limit")
        return encoded

    def _last_line(self, data: bytes) -> str:
        return _clean_text(data, self._profile.encoding).split("\n")[-1]

    def _prompt_matches(self, data: bytes, *, privileged: bool | None = None) -> bool:
        line = self._last_line(data)
        try:
            if privileged is None:
                return self._profile.matches_prompt(line) or self._profile.matches_prompt(
                    line, privileged=True
                )
            return self._profile.matches_prompt(line, privileged=privileged)
        except CliPromptGuardError as error:
            raise CliSshError(error.code, str(error)) from None

    def _pager_matches(self, data: bytes) -> bool:
        text = _clean_text(data, self._profile.encoding)
        return any(text.endswith(marker) for marker in self._profile.paging_markers)

    async def open_shell(self) -> str:
        if self._closed:
            raise CliSshError("CLI_SSH_SESSION_CLOSED", "The CLI SSH session is closed.")
        if not self._endpoint.capabilities.shell:
            raise CliSshError("CLI_SSH_SHELL_DISABLED", "CLI shell capability is disabled.")
        if self._shell_process is not None:
            raise CliSshError("CLI_SSH_SHELL_ALREADY_OPEN", "The CLI shell is already open.")
        try:
            process = await self._connection.create_process(
                term_type=self._profile.pty_type,
                term_size=(self._profile.pty_width, self._profile.pty_height),
                encoding=None,
                stderr=asyncssh.STDOUT,
            )
            self._shell_process = process
            raw, _, prompt = await self._read_shell_until_prompt(
                timeout=self._profile.shell_open_timeout_seconds,
                max_bytes=self._profile.banner_max_bytes,
                expected_privileged=None,
            )
        except asyncio.CancelledError:
            await self.close()
            raise
        except CliSshError:
            await self.close()
            raise
        except Exception:
            await self.close()
            raise CliSshError(
                "CLI_SSH_SHELL_OPEN_FAILED", "The CLI SSH shell could not be opened."
            ) from None
        normalized = _clean_text(raw, self._profile.encoding)
        if normalized.endswith(prompt):
            normalized = normalized[: -len(prompt)]
        self._banner = normalized.rstrip("\n")
        self._privileged = self._profile.matches_prompt(prompt, privileged=True)
        return self._banner

    async def _read_shell_until_prompt(
        self,
        *,
        timeout: float,
        max_bytes: int,
        expected_privileged: bool | None,
        password_prompt: str | None = None,
        redactions: tuple[bytes, ...] = (),
    ) -> tuple[bytes, int, str]:
        process = self._shell_process
        if process is None:
            raise CliSshError("CLI_SSH_SHELL_NOT_OPEN", "The CLI shell is not open.")
        captured = bytearray()
        page_count = 0

        async def consume() -> tuple[bytes, int, str]:
            nonlocal page_count
            loop = asyncio.get_running_loop()
            deadline = loop.time() + timeout
            while True:
                remaining = deadline - loop.time()
                if remaining <= 0:
                    raise CliSshError(
                        "CLI_SSH_PROMPT_NOT_FOUND",
                        "The expected CLI prompt was not found before its deadline.",
                    )
                deadline_limited = remaining <= self._profile.read_timeout_seconds
                read_budget = min(self._profile.read_timeout_seconds, remaining)
                try:
                    chunk = await asyncio.wait_for(
                        process.stdout.read(self._profile.read_chunk_bytes),
                        timeout=read_budget,
                    )
                except TimeoutError:
                    if deadline_limited or loop.time() >= deadline:
                        raise CliSshError(
                            "CLI_SSH_PROMPT_NOT_FOUND",
                            "The expected CLI prompt was not found before its deadline.",
                        ) from None
                    raise CliSshError(
                        "CLI_SSH_READ_TIMEOUT",
                        "The CLI SSH channel produced no data within its read timeout.",
                    ) from None
                if not chunk:
                    raise CliSshError(
                        "CLI_SSH_CHANNEL_CLOSED",
                        "The CLI SSH channel closed before the expected prompt.",
                    )
                if not isinstance(chunk, bytes):
                    raise CliSshError(
                        "CLI_SSH_NON_BINARY_DATA", "The CLI SSH channel returned text data."
                    )
                safe_chunk = chunk
                for secret in redactions:
                    if secret:
                        safe_chunk = safe_chunk.replace(secret, b"<redacted>")
                captured.extend(safe_chunk)
                self._record(
                    CliTranscriptDirection.SERVER_TO_CLIENT, CliChannelMode.SHELL, safe_chunk
                )
                if len(captured) > max_bytes:
                    raise CliSshError(
                        "CLI_SSH_OUTPUT_LIMIT", "CLI SSH output exceeded its hard byte limit."
                    )
                if password_prompt is not None and _clean_text(
                    bytes(captured), self._profile.encoding
                ).endswith(password_prompt):
                    return bytes(captured), page_count, password_prompt
                if self._pager_matches(bytes(captured)):
                    page_count += 1
                    if page_count > self._profile.max_pages:
                        raise CliSshError(
                            "CLI_SSH_PAGE_LIMIT", "CLI pagination exceeded its hard page limit."
                        )
                    process.stdin.write(self._profile.paging_response)
                    await process.stdin.drain()
                    self._record(
                        CliTranscriptDirection.CLIENT_TO_SERVER,
                        CliChannelMode.SHELL,
                        self._profile.paging_response,
                    )
                    continue
                if self._prompt_matches(bytes(captured), privileged=expected_privileged):
                    return bytes(captured), page_count, self._last_line(bytes(captured))

        return await consume()

    def _normalize_command_output(self, raw: bytes, command: str, prompt: str | None) -> str:
        text = _clean_text(raw, self._profile.encoding)
        for marker in self._profile.paging_markers:
            text = text.replace("\n" + marker, "")
            text = text.replace(marker, "")
        if prompt is not None and text.endswith(prompt):
            text = text[: -len(prompt)]
        text = text.strip("\n")
        if self._profile.command_echo:
            lines = text.split("\n")
            if lines and lines[0].strip() == command:
                text = "\n".join(lines[1:])
        return text.strip("\n")

    async def execute_shell(self, command: str) -> CliCommandResult:
        if self._shell_process is None:
            await self.open_shell()
        encoded = self._validate_command(command)
        process = self._shell_process
        assert process is not None
        wire = encoded + self._profile.line_ending
        self._record(CliTranscriptDirection.CLIENT_TO_SERVER, CliChannelMode.SHELL, wire)
        process.stdin.write(wire)
        await process.stdin.drain()
        raw, pages, prompt = await self._read_shell_until_prompt(
            timeout=self._profile.command_timeout_seconds,
            max_bytes=self._profile.output_max_bytes,
            expected_privileged=self._privileged,
        )
        return CliCommandResult(
            channel_mode=CliChannelMode.SHELL,
            command=command,
            raw_output=raw,
            normalized_output=self._normalize_command_output(raw, command, prompt),
            exit_status=None,
            final_prompt=prompt,
            page_count=pages,
        )

    async def enter_privileged_mode(self, secret: SecretValue | None = None) -> CliCommandResult:
        command = self._profile.privilege_command
        if command is None or self._profile.privileged_prompt_pattern is None:
            raise CliSshError(
                "CLI_PRIVILEGE_NOT_CONFIGURED", "The CLI profile has no privilege transition."
            )
        if self._profile.privilege_password_prompt is not None and secret is None:
            raise CliSshError(
                "CLI_PRIVILEGE_SECRET_REQUIRED",
                "The CLI privilege transition requires a typed secret.",
            )
        if self._shell_process is None:
            await self.open_shell()
        encoded = self._validate_command(command)
        process = self._shell_process
        assert process is not None
        wire = encoded + self._profile.line_ending
        self._record(CliTranscriptDirection.CLIENT_TO_SERVER, CliChannelMode.SHELL, wire)
        process.stdin.write(wire)
        await process.stdin.drain()
        try:
            first_raw, pages, marker = await self._read_shell_until_prompt(
                timeout=self._profile.command_timeout_seconds,
                max_bytes=self._profile.output_max_bytes,
                expected_privileged=True,
                password_prompt=self._profile.privilege_password_prompt,
            )
            raw = first_raw
            prompt = marker
            if marker == self._profile.privilege_password_prompt:
                if secret is None:
                    raise CliSshError(
                        "CLI_PRIVILEGE_SECRET_REQUIRED",
                        "The CLI privilege transition requires a typed secret.",
                    )
                secret_bytes = secret.reveal_bytes()
                process.stdin.write(secret_bytes + self._profile.line_ending)
                await process.stdin.drain()
                self._omitted_secret_inputs += 1
                second_raw, second_pages, prompt = await self._read_shell_until_prompt(
                    timeout=self._profile.command_timeout_seconds,
                    max_bytes=self._profile.output_max_bytes - len(first_raw),
                    expected_privileged=True,
                    redactions=(secret_bytes,),
                )
                raw += second_raw
                pages += second_pages
        finally:
            if secret is not None:
                secret.clear()
        self._privileged = True
        return CliCommandResult(
            channel_mode=CliChannelMode.SHELL,
            command=command,
            raw_output=raw,
            normalized_output=self._normalize_command_output(raw, command, prompt),
            exit_status=None,
            final_prompt=prompt,
            page_count=pages,
        )

    async def execute_exec(self, command: str) -> CliCommandResult:
        if self._closed:
            raise CliSshError("CLI_SSH_SESSION_CLOSED", "The CLI SSH session is closed.")
        if not self._endpoint.capabilities.exec:
            raise CliSshError("CLI_SSH_EXEC_DISABLED", "CLI exec capability is disabled.")
        encoded = self._validate_command(command)
        self._record(
            CliTranscriptDirection.CLIENT_TO_SERVER,
            CliChannelMode.EXEC,
            encoded + self._profile.line_ending,
        )

        async def run() -> tuple[bytes, int]:
            process = await self._connection.create_process(command, encoding=None)

            async def read_stream(stream: Any) -> bytes:
                data = bytearray()
                while True:
                    chunk = await stream.read(self._profile.read_chunk_bytes)
                    if not chunk:
                        return bytes(data)
                    if not isinstance(chunk, bytes):
                        raise CliSshError(
                            "CLI_SSH_NON_BINARY_DATA", "The CLI exec channel returned text data."
                        )
                    data.extend(chunk)
                    self._record(
                        CliTranscriptDirection.SERVER_TO_CLIENT, CliChannelMode.EXEC, chunk
                    )
                    if len(data) > self._profile.output_max_bytes:
                        raise CliSshError(
                            "CLI_SSH_OUTPUT_LIMIT", "CLI exec output exceeded its byte limit."
                        )

            stdout_task = asyncio.create_task(read_stream(process.stdout))
            stderr_task = asyncio.create_task(read_stream(process.stderr))
            try:
                stdout, stderr = await asyncio.gather(stdout_task, stderr_task)
                await process.wait_closed()
            finally:
                if not stdout_task.done():
                    stdout_task.cancel()
                if not stderr_task.done():
                    stderr_task.cancel()
                await asyncio.gather(stdout_task, stderr_task, return_exceptions=True)
                process.close()
                await process.wait_closed()
            raw = stdout + stderr
            if len(raw) > self._profile.output_max_bytes:
                raise CliSshError(
                    "CLI_SSH_OUTPUT_LIMIT", "Combined CLI exec output exceeded its byte limit."
                )
            return raw, process.exit_status

        try:
            raw, exit_status = await asyncio.wait_for(
                run(), timeout=self._profile.command_timeout_seconds
            )
        except TimeoutError:
            raise CliSshError("CLI_SSH_READ_TIMEOUT", "The CLI exec command timed out.") from None
        return CliCommandResult(
            channel_mode=CliChannelMode.EXEC,
            command=command,
            raw_output=raw,
            normalized_output=_clean_text(raw, self._profile.encoding).strip("\n"),
            exit_status=exit_status,
            final_prompt=None,
            page_count=0,
        )

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        process = self._shell_process
        self._shell_process = None
        try:
            if process is not None:
                process.close()
                await process.wait_closed()
        finally:
            try:
                self._connection.close()
                await self._connection.wait_closed()
            finally:
                for connection in self._parent_connections:
                    connection.close()
                    await connection.wait_closed()
