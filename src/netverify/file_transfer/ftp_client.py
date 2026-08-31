"""Bounded asynchronous FTP client for local verification runs.

The implementation deliberately owns the FTP control/data state machine instead
of delegating it to ``ftplib``.  That keeps address decisions, reply boundaries,
byte hashes, and publish/cleanup outcomes available as evidence.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import os
import re
import secrets
import time
from collections.abc import Awaitable, Callable
from dataclasses import asdict, dataclass, replace
from enum import Enum
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from netverify.security import SecretValue

_REPLY_LINE = re.compile(rb"^(\d{3})([ -])(.*)\r\n$")
_EPSV_PORT = re.compile(r"\((.)(?:\1){2}(\d+)\1\)")
_PASV_TUPLE = re.compile(r"\((\d+),(\d+),(\d+),(\d+),(\d+),(\d+)\)")


class FtpClientError(RuntimeError):
    """Stable, secret-free FTP failure."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        reply: FtpReply | None = None,
        ledger: FtpTransferLedger | None = None,
    ) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.reply = reply
        self.ledger = ledger


class FtpTransferMode(str, Enum):
    ASCII = "ascii"
    IMAGE = "image"


class FtpDataMode(str, Enum):
    PASSIVE = "passive"
    ACTIVE = "active"


class FtpPassiveAddressPolicy(str, Enum):
    STRICT_CONTROL_PEER = "strict_control_peer"
    CONTROL_PEER_OVERRIDE = "control_peer_override"


class FtpHashStatus(str, Enum):
    LOCAL_ONLY = "local_only"
    REMOTE_REDOWNLOAD_VERIFIED = "remote_redownload_verified"
    MISMATCH = "mismatch"
    NOT_APPLICABLE = "not_applicable"


@dataclass(frozen=True, slots=True)
class FtpReply:
    code: int
    lines: tuple[str, ...]
    raw_sha256: str


@dataclass(frozen=True, slots=True)
class FtpCredentials:
    username: str
    password: SecretValue

    def __post_init__(self) -> None:
        _validate_control_argument(self.username, "username")


@dataclass(frozen=True, slots=True)
class FtpNatRewriteProfile:
    """Exact active-mode address rewrite authorized by Ed25519 signature."""

    control_local_address: str
    advertised_address: str
    server_address: str
    server_port: int
    expires_unix: int
    signer_id: str
    signature: bytes

    def canonical_bytes(self) -> bytes:
        payload = {
            "advertised_address": str(ipaddress.ip_address(self.advertised_address)),
            "control_local_address": str(ipaddress.ip_address(self.control_local_address)),
            "expires_unix": self.expires_unix,
            "server_address": str(ipaddress.ip_address(self.server_address)),
            "server_port": self.server_port,
            "signer_id": self.signer_id,
            "type": "netverify.ftp.active-nat.v1",
        }
        return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def verify(
        self,
        public_key: bytes,
        *,
        control_local_address: str,
        server_address: str,
        server_port: int,
        now_unix: int,
    ) -> str:
        expected_local = str(ipaddress.ip_address(control_local_address))
        expected_server = str(ipaddress.ip_address(server_address))
        if str(ipaddress.ip_address(self.control_local_address)) != expected_local:
            raise FtpClientError(
                "ftp_nat_scope", "NAT profile does not match control local address"
            )
        if (
            str(ipaddress.ip_address(self.server_address)) != expected_server
            or self.server_port != server_port
        ):
            raise FtpClientError("ftp_nat_scope", "NAT profile does not match FTP server endpoint")
        if self.expires_unix < now_unix:
            raise FtpClientError("ftp_nat_expired", "NAT profile has expired")
        try:
            Ed25519PublicKey.from_public_bytes(public_key).verify(
                self.signature, self.canonical_bytes()
            )
        except (ValueError, TypeError) as exc:
            raise FtpClientError("ftp_nat_key", "invalid NAT signer public key") from exc
        except Exception as exc:
            raise FtpClientError(
                "ftp_nat_signature", "NAT profile signature verification failed"
            ) from exc
        return str(ipaddress.ip_address(self.advertised_address))


@dataclass(frozen=True, slots=True)
class FtpClientConfig:
    host: str
    port: int = 21
    connect_timeout: float = 5.0
    reply_timeout: float = 5.0
    data_timeout: float = 10.0
    max_reply_line_bytes: int = 4096
    max_reply_lines: int = 64
    max_reply_bytes: int = 65536
    max_transfer_bytes: int = 64 * 1024 * 1024
    chunk_bytes: int = 64 * 1024
    passive_address_policy: FtpPassiveAddressPolicy = FtpPassiveAddressPolicy.STRICT_CONTROL_PEER
    prefer_epsv: bool = True
    passive_port_min: int = 1
    passive_port_max: int = 65535
    max_data_leases: int = 128
    active_port_min: int = 49152
    active_port_max: int = 65535
    nat_profile: FtpNatRewriteProfile | None = None
    nat_signer_public_key: bytes | None = None

    def __post_init__(self) -> None:
        try:
            ipaddress.ip_address(self.host)
        except ValueError as exc:
            raise ValueError("FTP host must be an IP literal") from exc
        if not 1 <= self.port <= 65535:
            raise ValueError("FTP port must be between 1 and 65535")
        for name in ("connect_timeout", "reply_timeout", "data_timeout"):
            if getattr(self, name) <= 0:
                raise ValueError(f"{name} must be positive")
        for name in (
            "max_reply_line_bytes",
            "max_reply_lines",
            "max_reply_bytes",
            "max_transfer_bytes",
            "chunk_bytes",
            "max_data_leases",
        ):
            if getattr(self, name) <= 0:
                raise ValueError(f"{name} must be positive")
        if not 1 <= self.passive_port_min <= self.passive_port_max <= 65535:
            raise ValueError("invalid passive port range")
        if not 1 <= self.active_port_min <= self.active_port_max <= 65535:
            raise ValueError("invalid active port range")
        if (self.nat_profile is None) != (self.nat_signer_public_key is None):
            raise ValueError("NAT profile and signer public key must be supplied together")


@dataclass(frozen=True, slots=True)
class FtpTransferLedger:
    operation: str
    transfer_mode: FtpTransferMode
    data_mode: FtpDataMode
    control_local_address: str
    control_peer_address: str
    advertised_or_selected_address: str
    data_port: int
    passive_reply_address: str | None
    passive_address_overridden: bool
    rest_offset: int
    byte_count: int
    local_sha256: str | None
    remote_redownload_sha256: str | None
    hash_status: FtpHashStatus
    preliminary_reply_code: int
    final_reply_code: int
    duration_ns: int
    retry_count: int = 0
    partial: bool = False
    temp_remote_name: str | None = None
    final_remote_name: str | None = None
    cleanup_succeeded: bool | None = None

    @property
    def result_key(self) -> str:
        payload = {
            key: (value.value if isinstance(value, Enum) else value)
            for key, value in asdict(self).items()
        }
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()


@dataclass(frozen=True, slots=True)
class FtpTransferResult:
    data: bytes
    ledger: FtpTransferLedger


@dataclass(slots=True)
class _DataChannel:
    mode: FtpDataMode
    selected_address: str
    port: int
    reply_address: str | None = None
    address_overridden: bool = False
    reader: asyncio.StreamReader | None = None
    writer: asyncio.StreamWriter | None = None
    server: asyncio.AbstractServer | None = None
    accepted: asyncio.Future[tuple[asyncio.StreamReader, asyncio.StreamWriter]] | None = None
    client_tls_upgrade: Callable[[asyncio.StreamWriter], Awaitable[None]] | None = None
    tls_upgraded: bool = False

    async def streams(self, timeout: float) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        if self.reader is not None and self.writer is not None:
            streams = (self.reader, self.writer)
        else:
            if self.accepted is None:
                raise FtpClientError("ftp_data_state", "data channel has no stream source")
            try:
                streams = await asyncio.wait_for(self.accepted, timeout=timeout)
            except TimeoutError as exc:
                raise FtpClientError(
                    "ftp_data_timeout", "active data connection timed out"
                ) from exc
        if self.client_tls_upgrade is not None and not self.tls_upgraded:
            await self.client_tls_upgrade(streams[1])
            self.tls_upgraded = True
        return streams

    async def close(self) -> None:
        if self.writer is not None:
            self.writer.close()
            await _safe_wait_closed(self.writer)
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()


class FtpClient:
    """One bounded FTP control session; operations are serialized."""

    def __init__(self, config: FtpClientConfig) -> None:
        self.config = config
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._operation_lock = asyncio.Lock()
        self._data_leases = 0
        self._closed = False

    @property
    def control_local_address(self) -> str:
        writer = self._require_writer()
        return str(ipaddress.ip_address(writer.get_extra_info("sockname")[0]))

    @property
    def control_peer_address(self) -> str:
        writer = self._require_writer()
        return str(ipaddress.ip_address(writer.get_extra_info("peername")[0]))

    @classmethod
    async def connect(cls, config: FtpClientConfig, credentials: FtpCredentials) -> FtpClient:
        client = cls(config)
        try:
            client._reader, client._writer = await asyncio.wait_for(
                asyncio.open_connection(config.host, config.port),
                timeout=config.connect_timeout,
            )
            greeting = await client._read_reply()
            client._expect(greeting, {220}, "greeting")
            user_reply = await client._command("USER", credentials.username)
            if user_reply.code == 331:
                password_bytes = credentials.password.reveal_bytes()
                try:
                    password = password_bytes.decode("utf-8", errors="strict")
                    _validate_control_argument(password, "password")
                    login_reply = await client._command("PASS", password)
                finally:
                    del password_bytes
                client._expect(login_reply, {230}, "login")
            else:
                client._expect(user_reply, {230}, "login")
            return client
        except Exception:
            await client.close(send_quit=False)
            raise

    async def close(self, *, send_quit: bool = True) -> None:
        if self._closed:
            return
        self._closed = True
        if self._writer is not None:
            if send_quit and not self._writer.is_closing():
                try:
                    await self._command("QUIT")
                except Exception:
                    pass
            self._writer.close()
            await _safe_wait_closed(self._writer)

    async def __aenter__(self) -> FtpClient:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()

    async def list(
        self,
        path: str | None = None,
        *,
        data_mode: FtpDataMode = FtpDataMode.PASSIVE,
    ) -> FtpTransferResult:
        argument = None if path is None else _validate_path(path)
        return await self._receive_operation(
            operation="list",
            verb="LIST",
            argument=argument,
            transfer_mode=FtpTransferMode.ASCII,
            data_mode=data_mode,
        )

    async def download_bytes(
        self,
        remote_path: str,
        *,
        rest_offset: int = 0,
        transfer_mode: FtpTransferMode = FtpTransferMode.IMAGE,
        data_mode: FtpDataMode = FtpDataMode.PASSIVE,
    ) -> FtpTransferResult:
        if rest_offset < 0:
            raise ValueError("rest_offset must not be negative")
        return await self._receive_operation(
            operation="download",
            verb="RETR",
            argument=_validate_path(remote_path),
            transfer_mode=transfer_mode,
            data_mode=data_mode,
            rest_offset=rest_offset,
        )

    async def download_file(
        self,
        remote_path: str,
        destination: Path,
        *,
        transfer_mode: FtpTransferMode = FtpTransferMode.IMAGE,
        data_mode: FtpDataMode = FtpDataMode.PASSIVE,
    ) -> FtpTransferLedger:
        result = await self.download_bytes(
            remote_path,
            transfer_mode=transfer_mode,
            data_mode=data_mode,
        )
        destination = Path(destination)
        destination.parent.mkdir(parents=True, exist_ok=True)
        temporary = destination.with_name(f".{destination.name}.nvs-{secrets.token_hex(6)}.part")
        try:
            temporary.write_bytes(result.data)
            os.replace(temporary, destination)
        finally:
            temporary.unlink(missing_ok=True)
        return result.ledger

    async def resume_file(
        self,
        remote_path: str,
        existing_prefix: Path,
        destination: Path,
        *,
        data_mode: FtpDataMode = FtpDataMode.PASSIVE,
    ) -> FtpTransferLedger:
        prefix = Path(existing_prefix).read_bytes()
        if len(prefix) > self.config.max_transfer_bytes:
            raise FtpClientError("ftp_transfer_limit", "resume prefix exceeds transfer limit")
        suffix = await self.download_bytes(
            remote_path,
            rest_offset=len(prefix),
            data_mode=data_mode,
        )
        combined = prefix + suffix.data
        if len(combined) > self.config.max_transfer_bytes:
            raise FtpClientError("ftp_transfer_limit", "resumed file exceeds transfer limit")
        destination = Path(destination)
        destination.parent.mkdir(parents=True, exist_ok=True)
        temporary = destination.with_name(f".{destination.name}.nvs-{secrets.token_hex(6)}.part")
        try:
            temporary.write_bytes(combined)
            os.replace(temporary, destination)
        finally:
            temporary.unlink(missing_ok=True)
        return replace(
            suffix.ledger,
            byte_count=len(combined),
            local_sha256=hashlib.sha256(combined).hexdigest(),
        )

    async def upload_file(
        self,
        source: Path,
        final_remote_name: str,
        *,
        transfer_mode: FtpTransferMode = FtpTransferMode.IMAGE,
        data_mode: FtpDataMode = FtpDataMode.PASSIVE,
        verify_redownload: bool = True,
    ) -> FtpTransferLedger:
        source = Path(source)
        if source.stat().st_size > self.config.max_transfer_bytes:
            raise FtpClientError("ftp_transfer_limit", "source file exceeds transfer limit")
        return await self.upload_bytes(
            source.read_bytes(),
            final_remote_name,
            transfer_mode=transfer_mode,
            data_mode=data_mode,
            verify_redownload=verify_redownload,
        )

    async def upload_bytes(
        self,
        data: bytes,
        final_remote_name: str,
        *,
        transfer_mode: FtpTransferMode = FtpTransferMode.IMAGE,
        data_mode: FtpDataMode = FtpDataMode.PASSIVE,
        verify_redownload: bool = True,
    ) -> FtpTransferLedger:
        if len(data) > self.config.max_transfer_bytes:
            raise FtpClientError("ftp_transfer_limit", "upload exceeds transfer limit")
        final_name = _validate_path(final_remote_name)
        wire_data = (
            _ascii_wire_bytes(data) if transfer_mode is FtpTransferMode.ASCII else bytes(data)
        )
        local_hash = hashlib.sha256(wire_data).hexdigest()
        temp_name = f"{final_name}.nvs-{secrets.token_hex(8)}.part"
        started = time.monotonic_ns()
        uploaded: FtpTransferLedger | None = None
        cleanup_succeeded: bool | None = None
        try:
            uploaded = await self._send_operation(
                operation="upload_temp",
                verb="STOR",
                argument=temp_name,
                payload=wire_data,
                transfer_mode=transfer_mode,
                data_mode=data_mode,
            )
            remote_hash: str | None = None
            hash_status = FtpHashStatus.LOCAL_ONLY
            if verify_redownload:
                verification = await self.download_bytes(
                    temp_name,
                    transfer_mode=transfer_mode,
                    data_mode=data_mode,
                )
                remote_hash = hashlib.sha256(verification.data).hexdigest()
                if remote_hash != local_hash or len(verification.data) != len(wire_data):
                    hash_status = FtpHashStatus.MISMATCH
                    raise FtpClientError(
                        "ftp_upload_verify", "temporary upload byte verification failed"
                    )
                hash_status = FtpHashStatus.REMOTE_REDOWNLOAD_VERIFIED
            await self.rename(temp_name, final_name)
            cleanup_succeeded = True
            return replace(
                uploaded,
                operation="upload_publish",
                duration_ns=time.monotonic_ns() - started,
                local_sha256=local_hash,
                remote_redownload_sha256=remote_hash,
                hash_status=hash_status,
                temp_remote_name=temp_name,
                final_remote_name=final_name,
                cleanup_succeeded=True,
            )
        except Exception as exc:
            try:
                await self.delete(temp_name, missing_ok=True)
                cleanup_succeeded = True
            except Exception:
                cleanup_succeeded = False
            base_ledger = exc.ledger if isinstance(exc, FtpClientError) else uploaded
            if base_ledger is not None:
                failed_ledger = replace(
                    base_ledger,
                    operation="upload_failed",
                    duration_ns=time.monotonic_ns() - started,
                    local_sha256=local_hash,
                    hash_status=FtpHashStatus.MISMATCH
                    if verify_redownload
                    else FtpHashStatus.LOCAL_ONLY,
                    partial=True,
                    temp_remote_name=temp_name,
                    final_remote_name=final_name,
                    cleanup_succeeded=cleanup_succeeded,
                )
                if isinstance(exc, FtpClientError):
                    exc.ledger = failed_ledger
                else:
                    raise FtpClientError(
                        "ftp_upload_failed",
                        "upload failed after data transfer",
                        ledger=failed_ledger,
                    ) from exc
            raise

    async def rename(self, source: str, destination: str) -> tuple[FtpReply, FtpReply]:
        async with self._operation_lock:
            first = await self._command("RNFR", _validate_path(source))
            self._expect(first, {350}, "rename source")
            second = await self._command("RNTO", _validate_path(destination))
            self._expect(second, {250}, "rename destination")
            return first, second

    async def delete(self, remote_path: str, *, missing_ok: bool = False) -> FtpReply:
        async with self._operation_lock:
            reply = await self._command("DELE", _validate_path(remote_path))
            if missing_ok and reply.code == 550:
                return reply
            self._expect(reply, {250}, "delete")
            return reply

    async def make_directory(self, remote_path: str) -> FtpReply:
        async with self._operation_lock:
            reply = await self._command("MKD", _validate_path(remote_path))
            self._expect(reply, {257}, "make directory")
            return reply

    async def _receive_operation(
        self,
        *,
        operation: str,
        verb: str,
        argument: str | None,
        transfer_mode: FtpTransferMode,
        data_mode: FtpDataMode,
        rest_offset: int = 0,
    ) -> FtpTransferResult:
        async with self._operation_lock:
            started = time.monotonic_ns()
            await self._set_type(transfer_mode)
            if rest_offset:
                rest = await self._command("REST", str(rest_offset))
                self._expect(rest, {350}, "restart marker")
            channel = await self._prepare_data_channel(data_mode)
            try:
                preliminary = await self._command(verb, argument)
                self._expect(preliminary, {125, 150}, operation)
                reader, writer = await channel.streams(self.config.data_timeout)
                data = await self._read_data(reader)
                writer.close()
                await _safe_wait_closed(writer)
                final = await self._read_reply()
                self._expect(final, {226, 250}, f"{operation} completion")
            finally:
                await channel.close()
            digest = hashlib.sha256(data).hexdigest()
            ledger = self._ledger(
                operation=operation,
                transfer_mode=transfer_mode,
                channel=channel,
                rest_offset=rest_offset,
                byte_count=len(data),
                local_sha256=digest,
                hash_status=FtpHashStatus.LOCAL_ONLY,
                preliminary=preliminary,
                final=final,
                duration_ns=time.monotonic_ns() - started,
            )
            return FtpTransferResult(data=data, ledger=ledger)

    async def _send_operation(
        self,
        *,
        operation: str,
        verb: str,
        argument: str,
        payload: bytes,
        transfer_mode: FtpTransferMode,
        data_mode: FtpDataMode,
    ) -> FtpTransferLedger:
        async with self._operation_lock:
            started = time.monotonic_ns()
            await self._set_type(transfer_mode)
            channel = await self._prepare_data_channel(data_mode)
            preliminary: FtpReply | None = None
            final: FtpReply | None = None
            try:
                preliminary = await self._command(verb, argument)
                self._expect(preliminary, {125, 150}, operation)
                _reader, writer = await channel.streams(self.config.data_timeout)
                for offset in range(0, len(payload), self.config.chunk_bytes):
                    writer.write(payload[offset : offset + self.config.chunk_bytes])
                    await asyncio.wait_for(writer.drain(), timeout=self.config.data_timeout)
                writer.close()
                await _safe_wait_closed(writer)
                final = await self._read_reply()
                self._expect(final, {226, 250}, f"{operation} completion")
            except Exception as exc:
                if preliminary is not None:
                    failed = self._ledger(
                        operation=operation,
                        transfer_mode=transfer_mode,
                        channel=channel,
                        rest_offset=0,
                        byte_count=len(payload),
                        local_sha256=hashlib.sha256(payload).hexdigest(),
                        hash_status=FtpHashStatus.LOCAL_ONLY,
                        preliminary=preliminary,
                        final=final or FtpReply(0, (), hashlib.sha256(b"").hexdigest()),
                        duration_ns=time.monotonic_ns() - started,
                    )
                    failed = replace(failed, partial=True)
                    if isinstance(exc, FtpClientError):
                        exc.ledger = failed
                    else:
                        raise FtpClientError(
                            "ftp_data_write",
                            "upload data transfer failed",
                            ledger=failed,
                        ) from exc
                raise
            finally:
                await channel.close()
            assert preliminary is not None and final is not None
            return self._ledger(
                operation=operation,
                transfer_mode=transfer_mode,
                channel=channel,
                rest_offset=0,
                byte_count=len(payload),
                local_sha256=hashlib.sha256(payload).hexdigest(),
                hash_status=FtpHashStatus.LOCAL_ONLY,
                preliminary=preliminary,
                final=final,
                duration_ns=time.monotonic_ns() - started,
            )

    async def _prepare_data_channel(self, mode: FtpDataMode) -> _DataChannel:
        self._lease_data_port()
        if mode is FtpDataMode.PASSIVE:
            return await self._prepare_passive()
        return await self._prepare_active()

    async def _prepare_passive(self) -> _DataChannel:
        peer = self.control_peer_address
        reply_address: str | None = None
        overridden = False
        if self.config.prefer_epsv:
            reply = await self._command("EPSV")
            self._expect(reply, {229}, "extended passive mode")
            match = _EPSV_PORT.search(reply.lines[-1])
            if match is None:
                raise FtpClientError("ftp_epsv_reply", "malformed EPSV reply", reply=reply)
            port = int(match.group(2))
            selected = peer
        else:
            reply = await self._command("PASV")
            self._expect(reply, {227}, "passive mode")
            match = _PASV_TUPLE.search(reply.lines[-1])
            if match is None:
                raise FtpClientError("ftp_pasv_reply", "malformed PASV reply", reply=reply)
            values = tuple(int(match.group(index)) for index in range(1, 7))
            if any(value > 255 for value in values):
                raise FtpClientError(
                    "ftp_pasv_reply", "PASV tuple component exceeds 255", reply=reply
                )
            reply_address = ".".join(str(value) for value in values[:4])
            port = values[4] * 256 + values[5]
            if reply_address != peer:
                if (
                    self.config.passive_address_policy
                    is FtpPassiveAddressPolicy.STRICT_CONTROL_PEER
                ):
                    raise FtpClientError(
                        "ftp_pasv_address",
                        "PASV reply address differs from control peer",
                        reply=reply,
                    )
                overridden = True
            selected = peer
        self._validate_passive_port(port)
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(selected, port), timeout=self.config.data_timeout
            )
        except (OSError, TimeoutError) as exc:
            raise FtpClientError("ftp_data_connect", "passive data connection failed") from exc
        return _DataChannel(
            mode=FtpDataMode.PASSIVE,
            selected_address=selected,
            port=port,
            reply_address=reply_address,
            address_overridden=overridden,
            reader=reader,
            writer=writer,
        )

    async def _prepare_active(self) -> _DataChannel:
        loop = asyncio.get_running_loop()
        accepted: asyncio.Future[tuple[asyncio.StreamReader, asyncio.StreamWriter]] = (
            loop.create_future()
        )
        rejection_tasks: set[asyncio.Task[None]] = set()
        peer = self.control_peer_address

        async def reject(writer: asyncio.StreamWriter) -> None:
            writer.close()
            await _safe_wait_closed(writer)

        def on_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            remote = str(ipaddress.ip_address(writer.get_extra_info("peername")[0]))
            if remote != peer or accepted.done():
                task = asyncio.create_task(reject(writer))
                rejection_tasks.add(task)
                task.add_done_callback(rejection_tasks.discard)
                return
            accepted.set_result((reader, writer))

        local = self.control_local_address
        server: asyncio.AbstractServer | None = None
        selected_port = 0
        for port in range(self.config.active_port_min, self.config.active_port_max + 1):
            try:
                server = await asyncio.start_server(on_client, host=local, port=port)
                selected_port = port
                break
            except OSError:
                continue
        if server is None:
            raise FtpClientError(
                "ftp_active_ports", "no active data port is available in configured pool"
            )
        advertised = local
        if self.config.nat_profile is not None and self.config.nat_signer_public_key is not None:
            advertised = self.config.nat_profile.verify(
                self.config.nat_signer_public_key,
                control_local_address=local,
                server_address=peer,
                server_port=self.config.port,
                now_unix=int(time.time()),
            )
        address = ipaddress.ip_address(advertised)
        if address.version == 4:
            octets = advertised.split(".")
            argument = ",".join((*octets, str(selected_port // 256), str(selected_port % 256)))
            reply = await self._command("PORT", argument)
        else:
            reply = await self._command("EPRT", f"|2|{advertised}|{selected_port}|")
        try:
            self._expect(reply, {200}, "active data endpoint")
        except Exception:
            server.close()
            await server.wait_closed()
            raise
        return _DataChannel(
            mode=FtpDataMode.ACTIVE,
            selected_address=advertised,
            port=selected_port,
            server=server,
            accepted=accepted,
        )

    async def _set_type(self, mode: FtpTransferMode) -> None:
        reply = await self._command("TYPE", "A" if mode is FtpTransferMode.ASCII else "I")
        self._expect(reply, {200}, "transfer type")

    async def _read_data(self, reader: asyncio.StreamReader) -> bytes:
        chunks: list[bytes] = []
        total = 0
        while True:
            try:
                chunk = await asyncio.wait_for(
                    reader.read(self.config.chunk_bytes), timeout=self.config.data_timeout
                )
            except TimeoutError as exc:
                raise FtpClientError(
                    "ftp_data_timeout", f"data read timed out after {total} bytes"
                ) from exc
            if not chunk:
                break
            total += len(chunk)
            if total > self.config.max_transfer_bytes:
                raise FtpClientError("ftp_transfer_limit", "received data exceeds transfer limit")
            chunks.append(chunk)
        return b"".join(chunks)

    async def _command(self, verb: str, argument: str | None = None) -> FtpReply:
        writer = self._require_writer()
        if not verb.isascii() or not verb.isalpha() or len(verb) > 8:
            raise ValueError("invalid FTP command verb")
        line = (
            verb.upper()
            if argument is None
            else f"{verb.upper()} {_validate_control_argument(argument, 'argument')}"
        )
        encoded = line.encode("utf-8") + b"\r\n"
        if len(encoded) > self.config.max_reply_line_bytes:
            raise FtpClientError("ftp_command_limit", "FTP command exceeds configured line limit")
        writer.write(encoded)
        try:
            await asyncio.wait_for(writer.drain(), timeout=self.config.reply_timeout)
        except TimeoutError as exc:
            raise FtpClientError("ftp_control_timeout", "FTP command write timed out") from exc
        return await self._read_reply()

    async def _read_reply(self) -> FtpReply:
        reader = self._reader
        if reader is None:
            raise FtpClientError("ftp_control_state", "FTP control channel is not connected")
        raw_lines: list[bytes] = []
        decoded: list[str] = []
        expected_code: bytes | None = None
        while True:
            if len(raw_lines) >= self.config.max_reply_lines:
                raise FtpClientError("ftp_reply_limit", "FTP reply line limit exceeded")
            try:
                raw = await asyncio.wait_for(
                    reader.readuntil(b"\r\n"), timeout=self.config.reply_timeout
                )
            except asyncio.LimitOverrunError as exc:
                raise FtpClientError(
                    "ftp_reply_line", "FTP reply line exceeds stream limit"
                ) from exc
            except (asyncio.IncompleteReadError, EOFError) as exc:
                raise FtpClientError(
                    "ftp_control_eof", "FTP control channel closed during reply"
                ) from exc
            except TimeoutError as exc:
                raise FtpClientError("ftp_control_timeout", "FTP reply timed out") from exc
            if len(raw) > self.config.max_reply_line_bytes:
                raise FtpClientError("ftp_reply_line", "FTP reply line exceeds configured limit")
            raw_lines.append(raw)
            if sum(map(len, raw_lines)) > self.config.max_reply_bytes:
                raise FtpClientError("ftp_reply_limit", "FTP reply byte limit exceeded")
            if expected_code is None:
                match = _REPLY_LINE.match(raw)
                if match is None:
                    raise FtpClientError("ftp_reply_syntax", "malformed FTP reply line")
                code, separator, _text = match.groups()
                expected_code = code
                decoded.append(raw[:-2].decode("latin-1"))
                if separator == b" ":
                    break
                continue
            decoded.append(raw[:-2].decode("latin-1"))
            if raw.startswith(expected_code + b" "):
                break
        raw_reply = b"".join(raw_lines)
        return FtpReply(
            code=int(expected_code),
            lines=tuple(decoded),
            raw_sha256=hashlib.sha256(raw_reply).hexdigest(),
        )

    def _expect(self, reply: FtpReply, allowed: set[int], operation: str) -> None:
        if reply.code not in allowed:
            raise FtpClientError(
                "ftp_reply_code", f"unexpected reply during {operation}: {reply.code}", reply=reply
            )

    def _lease_data_port(self) -> None:
        self._data_leases += 1
        if self._data_leases > self.config.max_data_leases:
            raise FtpClientError(
                "ftp_data_lease_limit", "per-session data channel lease limit exceeded"
            )

    def _validate_passive_port(self, port: int) -> None:
        if not self.config.passive_port_min <= port <= self.config.passive_port_max:
            raise FtpClientError("ftp_passive_port", "passive port is outside configured pool")

    def _ledger(
        self,
        *,
        operation: str,
        transfer_mode: FtpTransferMode,
        channel: _DataChannel,
        rest_offset: int,
        byte_count: int,
        local_sha256: str | None,
        hash_status: FtpHashStatus,
        preliminary: FtpReply,
        final: FtpReply,
        duration_ns: int,
    ) -> FtpTransferLedger:
        return FtpTransferLedger(
            operation=operation,
            transfer_mode=transfer_mode,
            data_mode=channel.mode,
            control_local_address=self.control_local_address,
            control_peer_address=self.control_peer_address,
            advertised_or_selected_address=channel.selected_address,
            data_port=channel.port,
            passive_reply_address=channel.reply_address,
            passive_address_overridden=channel.address_overridden,
            rest_offset=rest_offset,
            byte_count=byte_count,
            local_sha256=local_sha256,
            remote_redownload_sha256=None,
            hash_status=hash_status,
            preliminary_reply_code=preliminary.code,
            final_reply_code=final.code,
            duration_ns=duration_ns,
        )

    def _require_writer(self) -> asyncio.StreamWriter:
        if self._writer is None or self._writer.is_closing():
            raise FtpClientError("ftp_control_state", "FTP control channel is not connected")
        return self._writer


def _validate_control_argument(value: str, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{label} must be a non-empty string")
    if "\r" in value or "\n" in value or "\x00" in value:
        raise ValueError(f"{label} contains a forbidden control character")
    return value


def _validate_path(path: str) -> str:
    return _validate_control_argument(path, "FTP path")


def _ascii_wire_bytes(data: bytes) -> bytes:
    """Canonicalize local LF text without silently accepting ambiguous bare CR."""

    if b"\r" in data.replace(b"\r\n", b""):
        raise FtpClientError("ftp_ascii_input", "ASCII upload contains a bare carriage return")
    return data.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")


async def _safe_wait_closed(writer: asyncio.StreamWriter) -> None:
    try:
        await writer.wait_closed()
    except (ConnectionError, OSError):
        pass
