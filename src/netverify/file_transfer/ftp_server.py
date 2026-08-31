"""Bounded, local-first FTP server with an explicit legacy-cleartext gate."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import time
from dataclasses import asdict, dataclass
from enum import Enum
from pathlib import Path

from netverify.security import SecretValue

from .ftp_client import FtpNatRewriteProfile, FtpTransferMode
from .path_policy import (
    FileTransferPathError,
    resolve_ftp_path,
    secure_root_usage,
    verify_existing_path,
    verify_open_handle,
)


class FtpServerError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


class FtpPermission(str, Enum):
    LIST = "list"
    READ = "read"
    WRITE = "write"
    RENAME = "rename"
    DELETE = "delete"


class FtpServerDataMode(str, Enum):
    PASSIVE = "passive"
    ACTIVE = "active"


@dataclass(frozen=True, slots=True)
class FtpPasswordRecord:
    salt: bytes
    digest: bytes
    iterations: int = 240_000

    @classmethod
    def from_secret(
        cls,
        secret: SecretValue,
        *,
        salt: bytes | None = None,
        iterations: int = 240_000,
    ) -> FtpPasswordRecord:
        if iterations < 100_000:
            raise ValueError("password iterations must be at least 100000")
        actual_salt = secrets.token_bytes(16) if salt is None else bytes(salt)
        if len(actual_salt) < 16:
            raise ValueError("password salt must contain at least 16 bytes")
        raw = secret.reveal_bytes()
        digest = hashlib.pbkdf2_hmac("sha256", raw, actual_salt, iterations)
        return cls(salt=actual_salt, digest=digest, iterations=iterations)

    def verify(self, candidate: bytes) -> bool:
        actual = hashlib.pbkdf2_hmac("sha256", candidate, self.salt, self.iterations)
        return hmac.compare_digest(actual, self.digest)


@dataclass(frozen=True, slots=True)
class FtpLegacyCleartextPolicy:
    enabled: bool
    expires_unix: int
    approval_id: str
    reason: str
    allow_anonymous: bool = False

    def validate(self, now_unix: int) -> None:
        if not self.enabled:
            raise FtpServerError("ftp_cleartext_disabled", "cleartext FTP policy is disabled")
        if self.expires_unix < now_unix:
            raise FtpServerError("ftp_cleartext_expired", "cleartext FTP policy has expired")
        if not self.approval_id or not self.reason:
            raise FtpServerError(
                "ftp_cleartext_audit", "cleartext FTP approval metadata is incomplete"
            )


@dataclass(frozen=True, slots=True)
class FtpServerUser:
    user_reference: str
    username: str
    password: FtpPasswordRecord
    root: Path
    permissions: frozenset[FtpPermission]
    quota_bytes: int
    max_file_bytes: int
    client_cidrs: tuple[str, ...] = ("127.0.0.0/8", "::1/128")
    passive_port_min: int = 1
    passive_port_max: int = 65535
    allow_overwrite: bool = False
    nat_profile: FtpNatRewriteProfile | None = None
    nat_signer_public_key: bytes | None = None

    def __post_init__(self) -> None:
        if not self.user_reference or not self.username:
            raise ValueError("user reference and username are required")
        root = Path(self.root)
        if not root.is_dir():
            raise ValueError("FTP user root must be an existing directory")
        if self.quota_bytes <= 0 or self.max_file_bytes <= 0:
            raise ValueError("FTP quota and file limit must be positive")
        if self.max_file_bytes > self.quota_bytes:
            raise ValueError("FTP file limit cannot exceed quota")
        if not 1 <= self.passive_port_min <= self.passive_port_max <= 65535:
            raise ValueError("invalid user passive port range")
        for cidr in self.client_cidrs:
            ipaddress.ip_network(cidr, strict=False)
        if (self.nat_profile is None) != (self.nat_signer_public_key is None):
            raise ValueError("NAT profile and signer key must be supplied together")


@dataclass(frozen=True, slots=True)
class FtpServerConfig:
    host: str
    port: int
    users: tuple[FtpServerUser, ...]
    cleartext_policy: FtpLegacyCleartextPolicy
    passive_port_min: int = 50000
    passive_port_max: int = 50100
    allow_active: bool = False
    max_sessions: int = 16
    max_commands_per_session: int = 1000
    max_line_bytes: int = 4096
    max_reply_count: int = 4096
    idle_timeout: float = 60.0
    data_timeout: float = 15.0
    chunk_bytes: int = 64 * 1024
    max_quota_scan_entries: int = 100_000

    def __post_init__(self) -> None:
        ipaddress.ip_address(self.host)
        if not 0 <= self.port <= 65535:
            raise ValueError("FTP server port must be between 0 and 65535")
        if not 1 <= self.passive_port_min <= self.passive_port_max <= 65535:
            raise ValueError("invalid FTP passive port pool")
        for name in (
            "max_sessions",
            "max_commands_per_session",
            "max_line_bytes",
            "max_reply_count",
            "chunk_bytes",
            "max_quota_scan_entries",
        ):
            if getattr(self, name) <= 0:
                raise ValueError(f"{name} must be positive")
        if self.idle_timeout <= 0 or self.data_timeout <= 0:
            raise ValueError("FTP timeouts must be positive")
        usernames = [user.username for user in self.users]
        if len(usernames) != len(set(usernames)):
            raise ValueError("FTP usernames must be unique")


@dataclass(frozen=True, slots=True)
class FtpServerControlEvent:
    session_id: str
    command: str
    authenticated_user_reference: str | None
    reply_codes: tuple[int, ...]
    result: str


@dataclass(frozen=True, slots=True)
class FtpServerAuditEvent:
    event: str
    approval_id: str
    user_reference: str | None
    peer_address: str | None
    allowed: bool
    reason: str


@dataclass(frozen=True, slots=True)
class FtpServerTransferLedger:
    session_id: str
    authenticated_user_reference: str
    command: str
    canonical_path: str
    opened_path: str | None
    control_local_address: str
    control_peer_address: str
    data_mode: FtpServerDataMode
    data_local_address: str
    data_local_port: int
    data_peer_address: str
    data_peer_port: int
    transfer_mode: FtpTransferMode
    rest_offset: int
    byte_count: int
    stream_sha256: str | None
    stored_sha256: str | None
    reply_codes: tuple[int, ...]
    result: str
    cleanup_succeeded: bool
    duration_ns: int

    @property
    def result_key(self) -> str:
        payload = {
            key: value.value if isinstance(value, Enum) else value
            for key, value in asdict(self).items()
        }
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()


@dataclass(slots=True)
class _DataState:
    mode: FtpServerDataMode
    local_address: str
    local_port: int
    peer_address: str
    peer_port: int
    listener: asyncio.AbstractServer | None = None
    accepted: asyncio.Future[tuple[asyncio.StreamReader, asyncio.StreamWriter]] | None = None


class FtpServer:
    def __init__(self, config: FtpServerConfig) -> None:
        self.config = config
        self.control_events: list[FtpServerControlEvent] = []
        self.audit_events: list[FtpServerAuditEvent] = []
        self.transfer_ledgers: list[FtpServerTransferLedger] = []
        self._server: asyncio.AbstractServer | None = None
        self._sessions: set[_FtpSession] = set()
        self._leased_passive_ports: set[int] = set()
        self._passive_lock = asyncio.Lock()
        self._closed = False
        self._resources_closed = False

    @property
    def endpoint(self) -> tuple[str, int]:
        if self._server is None or not self._server.sockets:
            raise FtpServerError("ftp_server_state", "FTP server is not running")
        host, port = self._server.sockets[0].getsockname()[:2]
        return str(host), int(port)

    async def start(self) -> tuple[str, int]:
        if self._server is not None:
            return self.endpoint
        self.config.cleartext_policy.validate(int(time.time()))
        self.audit_events.append(
            FtpServerAuditEvent(
                event="cleartext_listener_start",
                approval_id=self.config.cleartext_policy.approval_id,
                user_reference=None,
                peer_address=None,
                allowed=True,
                reason=self.config.cleartext_policy.reason,
            )
        )
        self._server = await asyncio.start_server(
            self._accept,
            self.config.host,
            self.config.port,
            limit=self.config.max_line_bytes + 2,
        )
        return self.endpoint

    async def close(self) -> None:
        if self._resources_closed:
            return
        self._resources_closed = True
        self._closed = True
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
        sessions = tuple(self._sessions)
        for session in sessions:
            await session.close()
        if sessions:
            await asyncio.gather(*(session.finished.wait() for session in sessions))
        if self._leased_passive_ports:
            raise FtpServerError(
                "ftp_passive_residual", "passive port leases remain after server close"
            )

    async def __aenter__(self) -> FtpServer:
        await self.start()
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()

    async def _accept(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if len(self._sessions) >= self.config.max_sessions:
            writer.write(b"421 too many sessions\r\n")
            await writer.drain()
            writer.close()
            await _wait_closed(writer)
            return
        session = _FtpSession(self, reader, writer)
        self._sessions.add(session)
        try:
            await session.run()
        finally:
            self._sessions.discard(session)
            session.finished.set()

    async def allocate_passive(self, session: _FtpSession) -> _DataState:
        await session.clear_data_state()
        user = session.require_authenticated()
        first_port = max(self.config.passive_port_min, user.passive_port_min)
        last_port = min(self.config.passive_port_max, user.passive_port_max)
        if first_port > last_port:
            raise FtpServerError(
                "ftp_passive_policy", "user passive range does not overlap server pool"
            )
        async with self._passive_lock:
            for port in range(first_port, last_port + 1):
                if port in self._leased_passive_ports:
                    continue
                self._leased_passive_ports.add(port)
                loop = asyncio.get_running_loop()
                accepted: asyncio.Future[tuple[asyncio.StreamReader, asyncio.StreamWriter]] = (
                    loop.create_future()
                )

                def on_data(
                    reader: asyncio.StreamReader,
                    writer: asyncio.StreamWriter,
                    *,
                    future: asyncio.Future[
                        tuple[asyncio.StreamReader, asyncio.StreamWriter]
                    ] = accepted,
                    expected_peer: str = session.control_peer_address,
                ) -> None:
                    peer = str(ipaddress.ip_address(writer.get_extra_info("peername")[0]))
                    if peer != expected_peer or future.done():
                        writer.close()
                        return
                    future.set_result((reader, writer))

                try:
                    listener = await asyncio.start_server(on_data, self.config.host, port)
                except OSError:
                    self._leased_passive_ports.discard(port)
                    continue
                return _DataState(
                    mode=FtpServerDataMode.PASSIVE,
                    local_address=session.control_local_address,
                    local_port=port,
                    peer_address=session.control_peer_address,
                    peer_port=0,
                    listener=listener,
                    accepted=accepted,
                )
        raise FtpServerError("ftp_passive_exhausted", "passive port pool is exhausted")

    async def release_passive(self, state: _DataState) -> None:
        if state.listener is not None:
            state.listener.close()
            await state.listener.wait_closed()
            state.listener = None
        async with self._passive_lock:
            self._leased_passive_ports.discard(state.local_port)


class _FtpSession:
    def __init__(
        self, server: FtpServer, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        self.server = server
        self.config = server.config
        self.reader = reader
        self.writer = writer
        self.session_id = secrets.token_hex(12)
        self.finished = asyncio.Event()
        self.user: FtpServerUser | None = None
        self.pending_username: str | None = None
        self.cwd: tuple[str, ...] = ()
        self.transfer_mode = FtpTransferMode.ASCII
        self.rest_offset = 0
        self.rename_source: Path | None = None
        self.data_state: _DataState | None = None
        self.reply_codes: list[int] = []
        self.reply_count = 0
        self.command_count = 0
        self._closed = False
        self._resources_closed = False

    @property
    def control_local_address(self) -> str:
        return str(ipaddress.ip_address(self.writer.get_extra_info("sockname")[0]))

    @property
    def control_peer_address(self) -> str:
        return str(ipaddress.ip_address(self.writer.get_extra_info("peername")[0]))

    async def run(self) -> None:
        await self.reply(220, "NetVerify bounded FTP ready")
        try:
            while not self._closed:
                try:
                    raw = await asyncio.wait_for(
                        self.reader.readline(), timeout=self.config.idle_timeout
                    )
                except TimeoutError:
                    await self.reply(421, "control idle timeout")
                    break
                except ValueError:
                    await self.reply(500, "command line exceeds limit")
                    break
                if not raw:
                    break
                if len(raw) > self.config.max_line_bytes or not raw.endswith(b"\n"):
                    await self.reply(500, "command line exceeds limit")
                    break
                try:
                    line = raw.rstrip(b"\r\n").decode("utf-8", errors="strict")
                except UnicodeDecodeError:
                    await self.reply(500, "command encoding rejected")
                    continue
                verb, separator, argument = line.partition(" ")
                verb = verb.upper()
                argument = argument if separator else ""
                self.command_count += 1
                if self.command_count > self.config.max_commands_per_session:
                    await self.reply(421, "command limit exceeded")
                    break
                self.reply_codes = []
                result = "ok"
                try:
                    await self.dispatch(verb, argument)
                except (FtpServerError, FileTransferPathError, OSError, ValueError) as exc:
                    result = getattr(exc, "code", type(exc).__name__)
                    if verb in {"LIST", "NLST", "RETR", "STOR"}:
                        await self.clear_data_state()
                    if not self.reply_codes or self.reply_codes[-1] < 400:
                        await self.reply(
                            530 if result == "ftp_auth_required" else 550, "operation rejected"
                        )
                finally:
                    self.server.control_events.append(
                        FtpServerControlEvent(
                            session_id=self.session_id,
                            command=verb if verb != "PASS" else "PASS",
                            authenticated_user_reference=self.user.user_reference
                            if self.user
                            else None,
                            reply_codes=tuple(self.reply_codes),
                            result=result,
                        )
                    )
        finally:
            await self.close()

    async def close(self) -> None:
        if self._resources_closed:
            return
        self._resources_closed = True
        self._closed = True
        await self.clear_data_state()
        self.writer.close()
        await _wait_closed(self.writer)

    async def dispatch(self, verb: str, argument: str) -> None:
        if verb == "USER":
            await self.command_user(argument)
        elif verb == "PASS":
            await self.command_pass(argument)
        elif verb == "QUIT":
            await self.reply(221, "goodbye")
            self._closed = True
        elif verb == "NOOP":
            await self.reply(200, "ok")
        elif verb == "SYST":
            await self.reply(215, "WINDOWS_NT")
        elif verb == "FEAT":
            await self.multiline_reply(211, ("EPSV", "PASV", "REST STREAM", "UTF8"), "end")
        else:
            self.require_authenticated()
            if verb == "TYPE":
                await self.command_type(argument)
            elif verb == "PWD":
                await self.reply(257, f'"{self.virtual_cwd()}" is current directory')
            elif verb == "CWD":
                await self.command_cwd(argument)
            elif verb in {"PASV", "EPSV"}:
                await self.command_passive(verb)
            elif verb in {"PORT", "EPRT"}:
                await self.command_active(verb, argument)
            elif verb in {"LIST", "NLST"}:
                await self.command_list(verb, argument or ".")
            elif verb == "RETR":
                await self.command_retr(argument)
            elif verb == "STOR":
                await self.command_stor(argument)
            elif verb == "REST":
                await self.command_rest(argument)
            elif verb == "RNFR":
                await self.command_rnfr(argument)
            elif verb == "RNTO":
                await self.command_rnto(argument)
            elif verb == "DELE":
                await self.command_dele(argument)
            elif verb == "MKD":
                await self.command_mkd(argument)
            else:
                await self.reply(502, "command not implemented")

    async def command_user(self, username: str) -> None:
        if not username or "\r" in username or "\n" in username:
            await self.reply(501, "invalid username")
            return
        self.user = None
        self.pending_username = username
        self.cwd = ()
        self.rename_source = None
        self.rest_offset = 0
        await self.reply(331, "password required")

    async def command_pass(self, password: str) -> None:
        if self.pending_username is None:
            await self.reply(503, "USER required before PASS")
            return
        try:
            self.config.cleartext_policy.validate(int(time.time()))
        except FtpServerError as exc:
            self.server.audit_events.append(
                FtpServerAuditEvent(
                    event="login",
                    approval_id=self.config.cleartext_policy.approval_id,
                    user_reference=None,
                    peer_address=self.control_peer_address,
                    allowed=False,
                    reason=exc.code,
                )
            )
            await self.reply(534, "cleartext login policy denied")
            return
        candidate = next(
            (user for user in self.config.users if user.username == self.pending_username), None
        )
        peer = ipaddress.ip_address(self.control_peer_address)
        allowed = False
        reason = "unknown_user_or_password"
        if candidate is not None and any(
            peer in ipaddress.ip_network(cidr, strict=False) for cidr in candidate.client_cidrs
        ):
            if candidate.username.lower() == "anonymous":
                allowed = self.config.cleartext_policy.allow_anonymous
                reason = "anonymous_policy"
            else:
                allowed = await asyncio.to_thread(
                    candidate.password.verify, password.encode("utf-8")
                )
                reason = "password_verification"
        elif candidate is not None:
            reason = "client_cidr"
        self.server.audit_events.append(
            FtpServerAuditEvent(
                event="login",
                approval_id=self.config.cleartext_policy.approval_id,
                user_reference=candidate.user_reference if candidate else None,
                peer_address=self.control_peer_address,
                allowed=allowed,
                reason=reason,
            )
        )
        self.pending_username = None
        if not allowed or candidate is None:
            await self.reply(530, "login incorrect")
            return
        self.user = candidate
        await self.reply(230, "logged in")

    async def command_type(self, argument: str) -> None:
        normalized = argument.upper()
        if normalized == "A":
            self.transfer_mode = FtpTransferMode.ASCII
        elif normalized in {"I", "L 8"}:
            self.transfer_mode = FtpTransferMode.IMAGE
        else:
            await self.reply(504, "unsupported transfer type")
            return
        await self.reply(200, "transfer type set")

    async def command_cwd(self, argument: str) -> None:
        path, virtual = self.resolve_path(argument)
        if not path.is_dir():
            await self.reply(550, "directory unavailable")
            return
        verify_existing_path(path, self.user.root, directory=True)
        self.cwd = tuple(part for part in virtual.split("/") if part)
        await self.reply(250, "directory changed")

    async def command_passive(self, verb: str) -> None:
        try:
            self.data_state = await self.server.allocate_passive(self)
        except FtpServerError:
            await self.reply(421, "passive port pool exhausted")
            return
        if verb == "EPSV":
            await self.reply(
                229, f"entering extended passive mode (|||{self.data_state.local_port}|)"
            )
        else:
            address = ipaddress.ip_address(self.control_local_address)
            if address.version != 4:
                await self.clear_data_state()
                await self.reply(522, "use EPSV for IPv6")
                return
            values = (
                *str(address).split("."),
                str(self.data_state.local_port // 256),
                str(self.data_state.local_port % 256),
            )
            await self.reply(227, "entering passive mode (" + ",".join(values) + ")")

    async def command_active(self, verb: str, argument: str) -> None:
        if not self.config.allow_active:
            await self.reply(502, "active mode disabled")
            return
        try:
            if verb == "PORT":
                values = tuple(int(value) for value in argument.split(","))
                if len(values) != 6 or any(not 0 <= value <= 255 for value in values):
                    raise ValueError
                address = ".".join(str(value) for value in values[:4])
                port = values[4] * 256 + values[5]
            else:
                delimiter = argument[:1]
                parts = argument.split(delimiter)
                if (
                    delimiter not in {"|", "!", "#"}
                    or len(parts) != 5
                    or parts[1] not in {"1", "2"}
                ):
                    raise ValueError
                address = str(ipaddress.ip_address(parts[2]))
                port = int(parts[3])
            if not 1 <= port <= 65535:
                raise ValueError
        except (ValueError, IndexError):
            await self.reply(501, "invalid active endpoint")
            return
        advertised = str(ipaddress.ip_address(address))
        peer = self.control_peer_address
        if advertised != peer:
            user = self.require_authenticated()
            if user.nat_profile is None or user.nat_signer_public_key is None:
                await self.reply(501, "active address does not match control peer")
                return
            try:
                approved = user.nat_profile.verify(
                    user.nat_signer_public_key,
                    control_local_address=peer,
                    server_address=self.control_local_address,
                    server_port=self.server.endpoint[1],
                    now_unix=int(time.time()),
                )
            except Exception:
                await self.reply(501, "active NAT profile rejected")
                return
            if approved != advertised:
                await self.reply(501, "active NAT address rejected")
                return
        await self.clear_data_state()
        self.data_state = _DataState(
            mode=FtpServerDataMode.ACTIVE,
            local_address=self.control_local_address,
            local_port=0,
            peer_address=advertised,
            peer_port=port,
        )
        await self.reply(200, "active endpoint accepted")

    async def command_list(self, command: str, argument: str) -> None:
        self.require_permission(FtpPermission.LIST)
        path, _virtual = self.resolve_path(argument)
        if not path.is_dir():
            await self.reply(550, "directory unavailable")
            await self.clear_data_state()
            return
        opened_directory = verify_existing_path(path, self.user.root, directory=True)
        lines: list[str] = []
        for child in sorted(path.iterdir(), key=lambda item: item.name.casefold()):
            checked, _ = self.resolve_path(
                str(child.relative_to(Path(self.user.root).resolve(strict=True)))
            )
            stat = checked.stat()
            if command == "NLST":
                lines.append(child.name)
            else:
                kind = "d" if checked.is_dir() else "-"
                lines.append(
                    f"{kind}rw-r--r-- 1 user group {stat.st_size} Jan 01 00:00 {child.name}"
                )
        payload = ("\r\n".join(lines) + ("\r\n" if lines else "")).encode("utf-8")
        await self.send_payload(command, path, payload, opened_path=str(opened_directory))

    async def command_mkd(self, argument: str) -> None:
        self.require_permission(FtpPermission.WRITE)
        path, virtual = self.resolve_path(argument)
        if path.exists() or not path.parent.is_dir():
            await self.reply(550, "directory unavailable")
            return
        verify_existing_path(path.parent, self.user.root, directory=True)
        path.mkdir()
        await self.reply(257, f'"{virtual}" created')

    async def command_retr(self, argument: str) -> None:
        self.require_permission(FtpPermission.READ)
        path, _virtual = self.resolve_path(argument)
        if not path.is_file():
            await self.reply(550, "file unavailable")
            await self.clear_data_state()
            return
        if path.stat().st_size > self.user.max_file_bytes:
            await self.reply(552, "file exceeds configured limit")
            await self.clear_data_state()
            return
        with path.open("rb") as file:
            opened = verify_open_handle(file, self.user.root)
            file.seek(self.rest_offset)
            local = file.read(self.user.max_file_bytes + 1)
        if len(local) > self.user.max_file_bytes:
            await self.reply(552, "file exceeds configured limit")
            return
        payload = _ascii_encode(local) if self.transfer_mode is FtpTransferMode.ASCII else local
        await self.send_payload("RETR", path, payload, opened_path=str(opened))

    async def command_stor(self, argument: str) -> None:
        self.require_permission(FtpPermission.WRITE)
        path, _virtual = self.resolve_path(argument)
        if path.exists() and not path.is_file():
            await self.reply(550, "target is not a regular file")
            await self.clear_data_state()
            return
        if path.exists() and not self.user.allow_overwrite and self.rest_offset == 0:
            await self.reply(553, "overwrite is disabled")
            await self.clear_data_state()
            return
        if self.rest_offset and self.transfer_mode is FtpTransferMode.ASCII:
            await self.reply(504, "ASCII upload resume is unsupported")
            await self.clear_data_state()
            return
        data_state = self.require_data_state()
        started = time.monotonic_ns()
        temp = path.with_name(f".{path.name}.nvs-{secrets.token_hex(8)}.part")
        reply_start = len(self.reply_codes)
        cleanup = False
        descriptor: tuple[str, int, str, int] | None = None
        wire = b""
        opened: Path | None = None
        data_writer: asyncio.StreamWriter | None = None
        try:
            await self.reply(150, "opening upload data")
            data_reader, data_writer, descriptor = await self.open_data_connection()
            wire = await self.read_data(data_reader, self.user.max_file_bytes)
            data_writer.close()
            await _wait_closed(data_writer)
            local = _ascii_decode(wire) if self.transfer_mode is FtpTransferMode.ASCII else wire
            prefix = b""
            if self.rest_offset:
                if not path.is_file() or self.rest_offset > path.stat().st_size:
                    raise FtpServerError("ftp_rest_offset", "upload restart offset is unavailable")
                with path.open("rb") as existing:
                    verify_open_handle(existing, self.user.root)
                    prefix = existing.read(self.rest_offset)
            final_local = prefix + local
            if len(final_local) > self.user.max_file_bytes:
                raise FtpServerError("ftp_file_limit", "uploaded file exceeds user limit")
            used = secure_root_usage(self.user.root, max_entries=self.config.max_quota_scan_entries)
            prior_size = path.stat().st_size if path.exists() else 0
            if used - prior_size + len(final_local) > self.user.quota_bytes:
                raise FtpServerError("ftp_quota", "user quota exceeded")
            if not path.parent.is_dir():
                raise FtpServerError("ftp_parent_missing", "upload parent directory does not exist")
            flags = "xb"
            with temp.open(flags) as output:
                output.write(final_local)
                output.flush()
                os.fsync(output.fileno())
                verify_open_handle(output, self.user.root)
            if temp.stat().st_size != len(final_local):
                raise FtpServerError("ftp_store_size", "temporary upload size verification failed")
            stored_hash = hashlib.sha256(temp.read_bytes()).hexdigest()
            if stored_hash != hashlib.sha256(final_local).hexdigest():
                raise FtpServerError("ftp_store_hash", "temporary upload hash verification failed")
            if path.exists() and not self.user.allow_overwrite and self.rest_offset == 0:
                raise FtpServerError("ftp_overwrite_race", "target appeared before publish")
            os.replace(temp, path)
            with path.open("rb") as published:
                opened = verify_open_handle(published, self.user.root)
            cleanup = not temp.exists()
            await self.reply(226, "upload complete")
            self.record_transfer(
                command="STOR",
                path=path,
                opened_path=str(opened),
                descriptor=descriptor,
                byte_count=len(wire),
                stream_hash=hashlib.sha256(wire).hexdigest(),
                stored_hash=stored_hash,
                replies=tuple(self.reply_codes[reply_start:]),
                result="complete",
                cleanup=cleanup,
                started=started,
            )
        except Exception as exc:
            temp.unlink(missing_ok=True)
            cleanup = not temp.exists()
            if not self.reply_codes or self.reply_codes[-1] < 400:
                await self.reply(
                    552 if getattr(exc, "code", "") in {"ftp_quota", "ftp_file_limit"} else 451,
                    "upload failed",
                )
            if descriptor is None:
                descriptor = self.data_descriptor(data_state)
            self.record_transfer(
                command="STOR",
                path=path,
                opened_path=str(opened) if opened else None,
                descriptor=descriptor,
                byte_count=len(wire),
                stream_hash=hashlib.sha256(wire).hexdigest() if wire else None,
                stored_hash=None,
                replies=tuple(self.reply_codes[reply_start:]),
                result=getattr(exc, "code", "failed"),
                cleanup=cleanup,
                started=started,
            )
        finally:
            if data_writer is not None and not data_writer.is_closing():
                data_writer.close()
                await _wait_closed(data_writer)
            self.rest_offset = 0
            await self.clear_data_state()

    async def command_rest(self, argument: str) -> None:
        try:
            offset = int(argument)
        except ValueError:
            await self.reply(501, "invalid restart marker")
            return
        if offset < 0 or offset > self.user.max_file_bytes:
            await self.reply(501, "restart marker outside limit")
            return
        self.rest_offset = offset
        await self.reply(350, "restart marker accepted")

    async def command_rnfr(self, argument: str) -> None:
        self.require_permission(FtpPermission.RENAME)
        path, _ = self.resolve_path(argument)
        if not path.is_file():
            await self.reply(550, "rename source unavailable")
            return
        verify_existing_path(path, self.user.root, directory=False)
        self.rename_source = path
        await self.reply(350, "rename destination required")

    async def command_rnto(self, argument: str) -> None:
        self.require_permission(FtpPermission.RENAME)
        if self.rename_source is None:
            await self.reply(503, "RNFR required before RNTO")
            return
        destination, _ = self.resolve_path(argument)
        if destination.exists() and not self.user.allow_overwrite:
            self.rename_source = None
            await self.reply(553, "overwrite is disabled")
            return
        source = self.rename_source
        self.rename_source = None
        verify_existing_path(source, self.user.root, directory=False)
        os.replace(source, destination)
        verify_existing_path(destination, self.user.root, directory=False)
        await self.reply(250, "rename complete")

    async def command_dele(self, argument: str) -> None:
        self.require_permission(FtpPermission.DELETE)
        path, _ = self.resolve_path(argument)
        if not path.is_file():
            await self.reply(550, "file unavailable")
            return
        verify_existing_path(path, self.user.root, directory=False)
        path.unlink()
        await self.reply(250, "delete complete")

    async def send_payload(
        self, command: str, path: Path, payload: bytes, *, opened_path: str
    ) -> None:
        state = self.require_data_state()
        started = time.monotonic_ns()
        reply_start = len(self.reply_codes)
        descriptor: tuple[str, int, str, int] | None = None
        result = "complete"
        writer: asyncio.StreamWriter | None = None
        try:
            await self.reply(150, "opening data connection")
            _reader, writer, descriptor = await self.open_data_connection()
            for offset in range(0, len(payload), self.config.chunk_bytes):
                writer.write(payload[offset : offset + self.config.chunk_bytes])
                await asyncio.wait_for(writer.drain(), timeout=self.config.data_timeout)
            writer.close()
            await _wait_closed(writer)
            await self.reply(226, "transfer complete")
        except Exception as exc:
            result = getattr(exc, "code", "failed")
            if not self.reply_codes or self.reply_codes[-1] < 400:
                await self.reply(426, "data transfer failed")
        finally:
            if writer is not None and not writer.is_closing():
                writer.close()
                await _wait_closed(writer)
            if descriptor is None:
                descriptor = self.data_descriptor(state)
            self.record_transfer(
                command=command,
                path=path,
                opened_path=opened_path,
                descriptor=descriptor,
                byte_count=len(payload),
                stream_hash=hashlib.sha256(payload).hexdigest(),
                stored_hash=None,
                replies=tuple(self.reply_codes[reply_start:]),
                result=result,
                cleanup=True,
                started=started,
            )
            self.rest_offset = 0
            await self.clear_data_state()

    async def read_data(self, reader: asyncio.StreamReader, max_bytes: int) -> bytes:
        chunks: list[bytes] = []
        total = 0
        while True:
            try:
                chunk = await asyncio.wait_for(
                    reader.read(self.config.chunk_bytes), timeout=self.config.data_timeout
                )
            except TimeoutError as exc:
                raise FtpServerError("ftp_data_timeout", "data receive timed out") from exc
            if not chunk:
                return b"".join(chunks)
            total += len(chunk)
            if total > max_bytes:
                raise FtpServerError("ftp_file_limit", "incoming data exceeds user file limit")
            chunks.append(chunk)

    async def open_data_connection(
        self,
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, tuple[str, int, str, int]]:
        state = self.require_data_state()
        if state.mode is FtpServerDataMode.PASSIVE:
            if state.accepted is None:
                raise FtpServerError("ftp_data_state", "passive accept state is missing")
            try:
                reader, writer = await asyncio.wait_for(
                    state.accepted, timeout=self.config.data_timeout
                )
            except TimeoutError as exc:
                raise FtpServerError(
                    "ftp_data_timeout", "passive data connection timed out"
                ) from exc
        else:
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(state.peer_address, state.peer_port),
                    timeout=self.config.data_timeout,
                )
            except (OSError, TimeoutError) as exc:
                raise FtpServerError("ftp_data_connect", "active data connection failed") from exc
        local_host, local_port = writer.get_extra_info("sockname")[:2]
        peer_host, peer_port = writer.get_extra_info("peername")[:2]
        if str(ipaddress.ip_address(peer_host)) != state.peer_address:
            writer.close()
            await _wait_closed(writer)
            raise FtpServerError("ftp_data_peer", "data peer differs from control-authorized peer")
        return (
            reader,
            writer,
            (
                str(ipaddress.ip_address(local_host)),
                int(local_port),
                str(ipaddress.ip_address(peer_host)),
                int(peer_port),
            ),
        )

    async def clear_data_state(self) -> None:
        state = self.data_state
        self.data_state = None
        if state is None:
            return
        if state.accepted is not None and state.accepted.done() and not state.accepted.cancelled():
            try:
                _reader, writer = state.accepted.result()
                if not writer.is_closing():
                    writer.close()
                    await _wait_closed(writer)
            except Exception:
                pass
        if state.mode is FtpServerDataMode.PASSIVE:
            await self.server.release_passive(state)

    def require_data_state(self) -> _DataState:
        if self.data_state is None:
            raise FtpServerError(
                "ftp_data_state", "PASV/EPSV/PORT/EPRT is required before transfer"
            )
        return self.data_state

    def data_descriptor(self, state: _DataState) -> tuple[str, int, str, int]:
        return (state.local_address, state.local_port, state.peer_address, state.peer_port)

    def resolve_path(self, requested: str) -> tuple[Path, str]:
        user = self.require_authenticated()
        return resolve_ftp_path(user.root, self.cwd, requested)

    def require_authenticated(self) -> FtpServerUser:
        if self.user is None:
            raise FtpServerError("ftp_auth_required", "authentication required")
        return self.user

    def require_permission(self, permission: FtpPermission) -> FtpServerUser:
        user = self.require_authenticated()
        if permission not in user.permissions:
            raise FtpServerError("ftp_permission", f"{permission.value} permission denied")
        return user

    def virtual_cwd(self) -> str:
        return "/" + "/".join(self.cwd)

    def record_transfer(
        self,
        *,
        command: str,
        path: Path,
        opened_path: str | None,
        descriptor: tuple[str, int, str, int],
        byte_count: int,
        stream_hash: str | None,
        stored_hash: str | None,
        replies: tuple[int, ...],
        result: str,
        cleanup: bool,
        started: int,
    ) -> None:
        state_mode = FtpServerDataMode.PASSIVE
        if self.data_state is not None:
            state_mode = self.data_state.mode
        self.server.transfer_ledgers.append(
            FtpServerTransferLedger(
                session_id=self.session_id,
                authenticated_user_reference=self.require_authenticated().user_reference,
                command=command,
                canonical_path=str(path),
                opened_path=opened_path,
                control_local_address=self.control_local_address,
                control_peer_address=self.control_peer_address,
                data_mode=state_mode,
                data_local_address=descriptor[0],
                data_local_port=descriptor[1],
                data_peer_address=descriptor[2],
                data_peer_port=descriptor[3],
                transfer_mode=self.transfer_mode,
                rest_offset=self.rest_offset,
                byte_count=byte_count,
                stream_sha256=stream_hash,
                stored_sha256=stored_hash,
                reply_codes=replies,
                result=result,
                cleanup_succeeded=cleanup,
                duration_ns=time.monotonic_ns() - started,
            )
        )

    async def reply(self, code: int, text: str) -> None:
        self.reply_count += 1
        if self.reply_count > self.config.max_reply_count:
            raise FtpServerError("ftp_reply_limit", "session reply limit exceeded")
        encoded = f"{code:03d} {text}\r\n".encode()
        if len(encoded) > self.config.max_line_bytes:
            raise FtpServerError("ftp_reply_line", "reply exceeds configured line limit")
        self.writer.write(encoded)
        await asyncio.wait_for(self.writer.drain(), timeout=self.config.idle_timeout)
        self.reply_codes.append(code)

    async def multiline_reply(self, code: int, lines: tuple[str, ...], final: str) -> None:
        self.reply_count += len(lines) + 2
        if self.reply_count > self.config.max_reply_count:
            raise FtpServerError("ftp_reply_limit", "session reply limit exceeded")
        payload = [f"{code:03d}-features", *lines, f"{code:03d} {final}"]
        if any(len(line.encode("utf-8")) + 2 > self.config.max_line_bytes for line in payload):
            raise FtpServerError("ftp_reply_line", "reply exceeds configured line limit")
        self.writer.write(("\r\n".join(payload) + "\r\n").encode("utf-8"))
        await asyncio.wait_for(self.writer.drain(), timeout=self.config.idle_timeout)
        self.reply_codes.append(code)


def _ascii_encode(local: bytes) -> bytes:
    if b"\r" in local.replace(b"\r\n", b""):
        raise FtpServerError("ftp_ascii_file", "local ASCII file contains a bare carriage return")
    return local.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")


def _ascii_decode(wire: bytes) -> bytes:
    if b"\r" in wire.replace(b"\r\n", b""):
        raise FtpServerError("ftp_ascii_stream", "ASCII stream contains a bare carriage return")
    return wire.replace(b"\r\n", b"\n")


async def _wait_closed(writer: asyncio.StreamWriter) -> None:
    try:
        await writer.wait_closed()
    except (ConnectionError, OSError):
        pass
