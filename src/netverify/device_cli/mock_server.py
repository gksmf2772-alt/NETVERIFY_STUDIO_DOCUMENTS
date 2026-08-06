"""Process-isolated scripted SSH/Telnet fixture servers.

This POST-V1 fixture capability is intentionally not imported by any V1 UI or
Local API command surface. The public launcher always runs the listener in a
separate interpreter process and transfers its typed password through stdin.
"""

from __future__ import annotations

import asyncio
import base64
import codecs
import hmac
import ipaddress
import json
import math
import os
import subprocess
import sys
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

import asyncssh

from netverify.security import SecretValue

from .telnet import TelnetNvtCodec

CLI_MOCK_RESULT_KEY = "cli.mock.server"
CLI_MOCK_V1_UI_EXPOSED = False
_MAX_PROFILE_BYTES = 1_048_576
_MAX_TEXT_BYTES = 1_048_576


class CliMockServerError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


class CliMockProtocol(str, Enum):
    SSH = "ssh"
    TELNET = "telnet"


@dataclass(frozen=True, slots=True)
class CliMockCommandRule:
    command: str
    response: str
    delay_ms: int = 0
    close_after_response: bool = False
    exit_status: int = 0

    def __post_init__(self) -> None:
        if (
            not self.command
            or self.command != self.command.strip()
            or "\r" in self.command
            or "\n" in self.command
            or "\x00" in self.command
        ):
            raise ValueError("CLI mock command must be one exact non-empty line")
        if (
            not isinstance(self.response, str)
            or len(self.response.encode("utf-8")) > _MAX_TEXT_BYTES
        ):
            raise ValueError("CLI mock response is invalid or too large")
        if (
            isinstance(self.delay_ms, bool)
            or not isinstance(self.delay_ms, int)
            or not 0 <= self.delay_ms <= 10_000
        ):
            raise ValueError("CLI mock command delay must be 0 to 10000 ms")
        if not isinstance(self.close_after_response, bool):
            raise TypeError("CLI mock close_after_response must be boolean")
        if (
            isinstance(self.exit_status, bool)
            or not isinstance(self.exit_status, int)
            or not 0 <= self.exit_status <= 255
        ):
            raise ValueError("CLI mock exit status must be 0 to 255")

    def to_dict(self) -> dict[str, object]:
        return {
            "close_after_response": self.close_after_response,
            "command": self.command,
            "delay_ms": self.delay_ms,
            "exit_status": self.exit_status,
            "response": self.response,
        }


@dataclass(frozen=True, slots=True)
class CliMockScenario:
    scenario_id: str
    protocol: CliMockProtocol
    bind_host: str
    bind_port: int
    encoding: str
    banner: str
    prompt: str
    username_prompt: str
    password_prompt: str
    command_rules: tuple[CliMockCommandRule, ...]
    unknown_command_response: str = "% Unknown command"
    echo_commands: bool = True
    banner_delay_ms: int = 0
    auth_delay_ms: int = 0
    close_after_banner: bool = False
    shell_enabled: bool = True
    exec_enabled: bool = True
    max_connections: int = 16

    def __post_init__(self) -> None:
        if not self.scenario_id.strip() or len(self.scenario_id) > 256:
            raise ValueError("CLI mock scenario_id is invalid")
        try:
            address = ipaddress.ip_address(self.bind_host)
        except ValueError:
            raise ValueError("CLI mock bind_host must be an IP literal") from None
        if not address.is_loopback:
            raise ValueError("CLI mock listeners are restricted to loopback")
        if (
            isinstance(self.bind_port, bool)
            or not isinstance(self.bind_port, int)
            or not 0 <= self.bind_port <= 65_535
        ):
            raise ValueError("CLI mock bind_port is invalid")
        try:
            canonical_encoding = codecs.lookup(self.encoding).name
        except LookupError:
            raise ValueError("CLI mock encoding is unknown") from None
        if canonical_encoding not in {"ascii", "cp949", "euc-kr", "iso8859-1", "utf-8"}:
            raise ValueError("CLI mock encoding is not allowlisted")
        object.__setattr__(self, "encoding", canonical_encoding)
        for label, value in (
            ("banner", self.banner),
            ("prompt", self.prompt),
            ("username_prompt", self.username_prompt),
            ("password_prompt", self.password_prompt),
            ("unknown_command_response", self.unknown_command_response),
        ):
            if (
                not isinstance(value, str)
                or len(value.encode(canonical_encoding)) > _MAX_TEXT_BYTES
            ):
                raise ValueError(f"CLI mock {label} is invalid or too large")
        if not self.prompt or not self.username_prompt or not self.password_prompt:
            raise ValueError("CLI mock auth and command prompts are required")
        if not self.command_rules or len(self.command_rules) > 10_000:
            raise ValueError("CLI mock requires 1 to 10000 command rules")
        commands = tuple(rule.command for rule in self.command_rules)
        if len(set(commands)) != len(commands):
            raise ValueError("CLI mock command rules must be unique")
        for delay in (self.banner_delay_ms, self.auth_delay_ms):
            if isinstance(delay, bool) or not isinstance(delay, int) or not 0 <= delay <= 10_000:
                raise ValueError("CLI mock delays must be 0 to 10000 ms")
        for flag in (
            self.echo_commands,
            self.close_after_banner,
            self.shell_enabled,
            self.exec_enabled,
        ):
            if not isinstance(flag, bool):
                raise TypeError("CLI mock behavior flags must be booleans")
        if (
            not self.shell_enabled
            and not self.exec_enabled
            and self.protocol is CliMockProtocol.SSH
        ):
            raise ValueError("CLI SSH mock must enable shell or exec")
        if (
            isinstance(self.max_connections, bool)
            or not isinstance(self.max_connections, int)
            or not 1 <= self.max_connections <= 1_000
        ):
            raise ValueError("CLI mock max_connections is invalid")
        encoded = json.dumps(
            self.to_dict(),
            ensure_ascii=True,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("ascii")
        if len(encoded) > _MAX_PROFILE_BYTES:
            raise ValueError("CLI mock scenario exceeds its profile byte limit")

    def to_dict(self) -> dict[str, object]:
        return {
            "auth_delay_ms": self.auth_delay_ms,
            "banner": self.banner,
            "banner_delay_ms": self.banner_delay_ms,
            "bind_host": self.bind_host,
            "bind_port": self.bind_port,
            "close_after_banner": self.close_after_banner,
            "command_rules": [rule.to_dict() for rule in self.command_rules],
            "echo_commands": self.echo_commands,
            "encoding": self.encoding,
            "exec_enabled": self.exec_enabled,
            "max_connections": self.max_connections,
            "password_prompt": self.password_prompt,
            "prompt": self.prompt,
            "protocol": self.protocol.value,
            "scenario_id": self.scenario_id,
            "shell_enabled": self.shell_enabled,
            "unknown_command_response": self.unknown_command_response,
            "username_prompt": self.username_prompt,
        }

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> CliMockScenario:
        expected = {
            "auth_delay_ms",
            "banner",
            "banner_delay_ms",
            "bind_host",
            "bind_port",
            "close_after_banner",
            "command_rules",
            "echo_commands",
            "encoding",
            "exec_enabled",
            "max_connections",
            "password_prompt",
            "prompt",
            "protocol",
            "scenario_id",
            "shell_enabled",
            "unknown_command_response",
            "username_prompt",
        }
        if set(value) != expected or not isinstance(value.get("command_rules"), list):
            raise ValueError("CLI mock scenario JSON shape is invalid")
        rules = []
        for item in value["command_rules"]:
            if not isinstance(item, dict) or set(item) != {
                "close_after_response",
                "command",
                "delay_ms",
                "exit_status",
                "response",
            }:
                raise ValueError("CLI mock command rule JSON shape is invalid")
            rules.append(CliMockCommandRule(**item))
        inputs = dict(value)
        inputs["protocol"] = CliMockProtocol(inputs["protocol"])
        inputs["command_rules"] = tuple(rules)
        return cls(**inputs)


@dataclass(frozen=True, slots=True)
class CliMockCredential:
    username: str
    password: SecretValue

    def __post_init__(self) -> None:
        if not self.username.strip():
            raise ValueError("CLI mock username is required")

    def clear(self) -> None:
        self.password.clear()


@dataclass(frozen=True, slots=True)
class CliMockReady:
    result_key: str
    scenario_id: str
    protocol: CliMockProtocol
    pid: int
    bind_host: str
    bind_port: int
    host_key_fingerprint: str | None
    host_public_key_openssh: bytes | None
    v1_ui_exposed: bool


@dataclass(frozen=True, slots=True)
class CliMockSnapshot:
    result_key: str
    scenario_id: str
    protocol: CliMockProtocol
    pid: int
    connections: int
    authentication_attempts: int
    authentication_successes: int
    commands: tuple[str, ...]
    closed_connections: int


class CliMockProcessController:
    """Parent-side handle for a single isolated mock listener process."""

    def __init__(
        self,
        process: asyncio.subprocess.Process,
        ready: CliMockReady,
        *,
        stop_timeout_seconds: float,
    ) -> None:
        self._process = process
        self.ready = ready
        self._stop_timeout_seconds = stop_timeout_seconds
        self._stopped = False
        self.snapshot: CliMockSnapshot | None = None

    @classmethod
    async def start(
        cls,
        scenario: CliMockScenario,
        credential: CliMockCredential,
        *,
        startup_timeout_seconds: float = 10.0,
        stop_timeout_seconds: float = 10.0,
        python_executable: str | None = None,
    ) -> CliMockProcessController:
        for timeout in (startup_timeout_seconds, stop_timeout_seconds):
            if (
                isinstance(timeout, bool)
                or not isinstance(timeout, int | float)
                or not math.isfinite(timeout)
                or not 0 < timeout <= 300
            ):
                raise ValueError("CLI mock process timeouts are invalid")
        if not isinstance(credential, CliMockCredential):
            raise TypeError("CLI mock process requires CliMockCredential")
        try:
            password = credential.password.reveal_bytes()
            payload = {
                "credential": {
                    "password_b64": base64.b64encode(password).decode("ascii"),
                    "username": credential.username,
                },
                "scenario": scenario.to_dict(),
            }
            encoded = (
                json.dumps(
                    payload,
                    ensure_ascii=True,
                    separators=(",", ":"),
                    sort_keys=True,
                ).encode("ascii")
                + b"\n"
            )
        finally:
            credential.clear()
        if len(encoded) > _MAX_PROFILE_BYTES * 2:
            raise CliMockServerError(
                "CLI_MOCK_BOOTSTRAP_LIMIT", "CLI mock bootstrap payload is too large."
            )
        executable = python_executable or sys.executable
        creationflags = 0
        if os.name == "nt":
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        process = await asyncio.create_subprocess_exec(
            executable,
            "-m",
            "netverify.device_cli.mock_worker",
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            creationflags=creationflags,
        )
        assert process.stdin is not None
        assert process.stdout is not None
        process.stdin.write(encoded)
        await process.stdin.drain()
        try:
            line = await asyncio.wait_for(
                process.stdout.readline(), timeout=startup_timeout_seconds
            )
        except TimeoutError:
            await cls._terminate(process)
            raise CliMockServerError(
                "CLI_MOCK_START_TIMEOUT", "CLI mock worker did not become ready."
            ) from None
        try:
            message = json.loads(line)
        except (json.JSONDecodeError, UnicodeDecodeError):
            await cls._terminate(process)
            raise CliMockServerError(
                "CLI_MOCK_START_PROTOCOL_INVALID",
                "CLI mock worker returned an invalid ready message.",
            ) from None
        if not isinstance(message, dict) or message.get("status") != "ready":
            await cls._terminate(process)
            raise CliMockServerError(
                str(message.get("code", "CLI_MOCK_START_FAILED")),
                "CLI mock worker failed before readiness.",
            )
        try:
            ready = cls._ready_from_message(message)
        except (KeyError, TypeError, ValueError):
            await cls._terminate(process)
            raise CliMockServerError(
                "CLI_MOCK_START_PROTOCOL_INVALID",
                "CLI mock worker returned invalid readiness metadata.",
            ) from None
        if (
            ready.result_key != CLI_MOCK_RESULT_KEY
            or ready.scenario_id != scenario.scenario_id
            or ready.protocol is not scenario.protocol
            or ready.bind_host != scenario.bind_host
            or not 1 <= ready.bind_port <= 65_535
        ):
            await cls._terminate(process)
            raise CliMockServerError(
                "CLI_MOCK_START_PROTOCOL_INVALID",
                "CLI mock worker returned mismatched readiness metadata.",
            )
        if ready.pid <= 0 or ready.pid == os.getpid():
            await cls._terminate(process)
            raise CliMockServerError(
                "CLI_MOCK_PROCESS_ISOLATION_FAILED",
                "CLI mock listener did not start outside the parent process.",
            )
        if ready.v1_ui_exposed:
            await cls._terminate(process)
            raise CliMockServerError(
                "CLI_MOCK_V1_UI_EXPOSURE_FORBIDDEN",
                "POST-V1 CLI mock cannot be exposed in the V1 UI.",
            )
        return cls(process, ready, stop_timeout_seconds=stop_timeout_seconds)

    @staticmethod
    def _ready_from_message(message: dict[str, Any]) -> CliMockReady:
        key_b64 = message.get("host_public_key_b64")
        return CliMockReady(
            result_key=str(message["result_key"]),
            scenario_id=str(message["scenario_id"]),
            protocol=CliMockProtocol(message["protocol"]),
            pid=int(message["pid"]),
            bind_host=str(message["bind_host"]),
            bind_port=int(message["bind_port"]),
            host_key_fingerprint=(
                None
                if message.get("host_key_fingerprint") is None
                else str(message["host_key_fingerprint"])
            ),
            host_public_key_openssh=(
                None if key_b64 is None else base64.b64decode(key_b64, validate=True)
            ),
            v1_ui_exposed=bool(message["v1_ui_exposed"]),
        )

    async def stop(self) -> CliMockSnapshot:
        if self._stopped:
            if self.snapshot is None:
                raise CliMockServerError(
                    "CLI_MOCK_STOP_INCOMPLETE", "CLI mock process stopped without a snapshot."
                )
            return self.snapshot
        self._stopped = True
        if self._process.returncode is not None:
            raise CliMockServerError(
                "CLI_MOCK_PROCESS_EXITED", "CLI mock process exited before stop."
            )
        assert self._process.stdin is not None
        assert self._process.stdout is not None
        self._process.stdin.write(b"STOP\n")
        await self._process.stdin.drain()
        try:
            line = await asyncio.wait_for(
                self._process.stdout.readline(), timeout=self._stop_timeout_seconds
            )
            await asyncio.wait_for(self._process.wait(), timeout=self._stop_timeout_seconds)
        except TimeoutError:
            await self._terminate(self._process)
            raise CliMockServerError(
                "CLI_MOCK_STOP_TIMEOUT", "CLI mock worker did not stop cleanly."
            ) from None
        try:
            message = json.loads(line)
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise CliMockServerError(
                "CLI_MOCK_STOP_PROTOCOL_INVALID",
                "CLI mock worker returned an invalid snapshot.",
            ) from None
        if not isinstance(message, dict) or message.get("status") != "stopped":
            raise CliMockServerError(
                "CLI_MOCK_STOP_FAILED", "CLI mock worker did not return a stopped snapshot."
            )
        try:
            commands = message["commands"]
            if not isinstance(commands, list):
                raise TypeError("commands must be a list")
            snapshot = CliMockSnapshot(
                result_key=str(message["result_key"]),
                scenario_id=str(message["scenario_id"]),
                protocol=CliMockProtocol(message["protocol"]),
                pid=int(message["pid"]),
                connections=int(message["connections"]),
                authentication_attempts=int(message["authentication_attempts"]),
                authentication_successes=int(message["authentication_successes"]),
                commands=tuple(str(value) for value in commands),
                closed_connections=int(message["closed_connections"]),
            )
        except (KeyError, TypeError, ValueError):
            raise CliMockServerError(
                "CLI_MOCK_STOP_PROTOCOL_INVALID",
                "CLI mock worker returned invalid snapshot metadata.",
            ) from None
        if (
            snapshot.result_key != CLI_MOCK_RESULT_KEY
            or snapshot.scenario_id != self.ready.scenario_id
            or snapshot.protocol is not self.ready.protocol
            or snapshot.pid != self.ready.pid
        ):
            raise CliMockServerError(
                "CLI_MOCK_STOP_PROTOCOL_INVALID",
                "CLI mock worker returned mismatched snapshot metadata.",
            )
        self.snapshot = snapshot
        return snapshot

    async def close(self) -> None:
        if not self._stopped and self._process.returncode is None:
            try:
                await self.stop()
            except CliMockServerError:
                await self._terminate(self._process)

    @staticmethod
    async def _terminate(process: asyncio.subprocess.Process) -> None:
        if process.returncode is None:
            process.terminate()
            try:
                await asyncio.wait_for(process.wait(), timeout=5)
            except TimeoutError:
                process.kill()
                await process.wait()


@dataclass(slots=True)
class _RuntimeState:
    connections: int = 0
    authentication_attempts: int = 0
    authentication_successes: int = 0
    commands: list[str] = field(default_factory=list)
    closed_connections: int = 0


class _TelnetInputParser:
    def __init__(self) -> None:
        self._state = "data"
        self._pending_cr = False
        self._application = bytearray()

    def feed(self, chunk: bytes) -> tuple[bytes, ...]:
        lines: list[bytes] = []
        for value in chunk:
            if self._state == "data":
                if value == 255:
                    self._state = "iac"
                else:
                    self._append(value, lines)
            elif self._state == "iac":
                if value == 255:
                    self._append(255, lines)
                    self._state = "data"
                elif value in (251, 252, 253, 254):
                    self._state = "option"
                elif value == 250:
                    self._state = "subneg"
                else:
                    self._state = "data"
            elif self._state == "option":
                self._state = "data"
            elif self._state == "subneg":
                if value == 255:
                    self._state = "subneg-iac"
            elif value == 240:
                self._state = "data"
            elif value != 255:
                self._state = "subneg"
        return tuple(lines)

    def _append(self, value: int, lines: list[bytes]) -> None:
        if self._pending_cr:
            self._pending_cr = False
            if value == 10:
                lines.append(bytes(self._application))
                self._application.clear()
                return
            if value == 0:
                self._application.append(13)
                return
            self._application.append(13)
        if value == 13:
            self._pending_cr = True
        elif value == 10:
            lines.append(bytes(self._application))
            self._application.clear()
        else:
            self._application.append(value)


class _SshSession(asyncssh.SSHServerSession[bytes]):
    def __init__(self, runtime: _CliMockRuntime) -> None:
        self._runtime = runtime
        self._channel: asyncssh.SSHServerChannel[bytes] | None = None
        self._shell = False
        self._exec_command: str | None = None
        self._input = bytearray()
        self._tail: asyncio.Task[None] | None = None

    def connection_made(self, channel: asyncssh.SSHServerChannel[bytes]) -> None:
        self._channel = channel

    def pty_requested(
        self,
        term_type: str,
        term_size: tuple[int, int, int, int],
        term_modes: dict[int, int],
    ) -> bool:
        del term_type, term_size, term_modes
        return True

    def shell_requested(self) -> bool:
        self._shell = self._runtime.scenario.shell_enabled
        return self._shell

    def exec_requested(self, command: str) -> bool:
        if not self._runtime.scenario.exec_enabled:
            return False
        self._exec_command = command
        return True

    def session_started(self) -> None:
        if self._shell:
            self._tail = asyncio.create_task(self._emit_banner())
        elif self._exec_command is not None:
            self._tail = asyncio.create_task(self._handle_exec(self._exec_command))

    async def _emit_banner(self) -> None:
        await asyncio.sleep(self._runtime.scenario.banner_delay_ms / 1000)
        if self._channel is None:
            return
        self._channel.write(
            self._runtime.encode(self._runtime.scenario.banner + self._runtime.scenario.prompt)
        )
        if self._runtime.scenario.close_after_banner:
            self._channel.close()

    def data_received(self, data: bytes, datatype: asyncssh.DataType) -> None:
        if datatype is not None or not isinstance(data, bytes):
            if self._channel is not None:
                self._channel.close()
            return
        self._input.extend(data)
        while b"\n" in self._input:
            line, _, remaining = self._input.partition(b"\n")
            self._input = bytearray(remaining)
            command = line.rstrip(b"\r").decode(self._runtime.scenario.encoding, errors="replace")
            previous = self._tail
            self._tail = asyncio.create_task(self._handle_shell(previous, command))

    async def _handle_shell(self, previous: asyncio.Task[None] | None, command: str) -> None:
        if previous is not None:
            await asyncio.gather(previous, return_exceptions=True)
        rule = self._runtime.record_command(command)
        await asyncio.sleep(rule.delay_ms / 1000)
        if self._channel is None:
            return
        prefix = command + "\r\n" if self._runtime.scenario.echo_commands else ""
        self._channel.write(self._runtime.encode(prefix + rule.response + "\r\n"))
        if rule.close_after_response:
            self._runtime.state.closed_connections += 1
            self._channel.close()
        else:
            self._channel.write(self._runtime.encode(self._runtime.scenario.prompt))

    async def _handle_exec(self, command: str) -> None:
        rule = self._runtime.record_command(command)
        await asyncio.sleep(rule.delay_ms / 1000)
        if self._channel is None:
            return
        self._channel.write(self._runtime.encode(rule.response + "\r\n"))
        self._channel.exit(rule.exit_status)
        self._channel.close()


class _SshServer(asyncssh.SSHServer):
    def __init__(self, runtime: _CliMockRuntime) -> None:
        self._runtime = runtime

    def connection_made(self, connection: asyncssh.SSHServerConnection) -> None:
        self._runtime.register_ssh_connection(connection)

    def connection_lost(self, exc: Exception | None) -> None:
        del exc

    def begin_auth(self, username: str) -> bool:
        del username
        self._runtime.state.authentication_attempts += 1
        return True

    def password_auth_supported(self) -> bool:
        return True

    async def validate_password(self, username: str, password: str) -> bool:
        await asyncio.sleep(self._runtime.scenario.auth_delay_ms / 1000)
        accepted = hmac.compare_digest(username, self._runtime.username) and hmac.compare_digest(
            password.encode("utf-8"), bytes(self._runtime.password)
        )
        if accepted:
            self._runtime.state.authentication_successes += 1
        return accepted

    def session_requested(self) -> _SshSession | bool:
        if self._runtime.state.connections > self._runtime.scenario.max_connections:
            return False
        return _SshSession(self._runtime)


class _CliMockRuntime:
    def __init__(
        self,
        scenario: CliMockScenario,
        username: str,
        password: bytearray,
    ) -> None:
        self.scenario = scenario
        self.username = username
        self.password = password
        self.state = _RuntimeState()
        self._listener: Any | None = None
        self._ssh_connections: set[Any] = set()
        self._telnet_writers: set[asyncio.StreamWriter] = set()
        self._host_key: asyncssh.SSHKey | None = None
        self._unknown_rule = CliMockCommandRule(
            command="__unknown__",
            response=scenario.unknown_command_response,
        )

    def encode(self, value: str) -> bytes:
        return value.encode(self.scenario.encoding)

    def telnet_wire(self, value: str) -> bytes:
        logical = value.replace("\r\n", "\n")
        return TelnetNvtCodec.encode_application(self.encode(logical))

    def register_ssh_connection(self, connection: Any) -> None:
        self.state.connections += 1
        self._ssh_connections.add(connection)

    def record_command(self, command: str) -> CliMockCommandRule:
        self.state.commands.append(command)
        return next(
            (rule for rule in self.scenario.command_rules if rule.command == command),
            self._unknown_rule,
        )

    async def start(self) -> CliMockReady:
        if self.scenario.protocol is CliMockProtocol.SSH:
            self._host_key = asyncssh.generate_private_key("ssh-ed25519")
            self._listener = await asyncssh.create_server(
                lambda: _SshServer(self),
                self.scenario.bind_host,
                self.scenario.bind_port,
                config=None,
                server_host_keys=[self._host_key],
                kex_algs=("curve25519-sha256",),
                encryption_algs=("aes256-gcm@openssh.com",),
                mac_algs=("hmac-sha2-256",),
                compression_algs=("none",),
                encoding=None,
                login_timeout=10,
            )
            port = self._listener.get_port()
            fingerprint = self._host_key.get_fingerprint("sha256")
            public_key = self._host_key.export_public_key("openssh")
        else:
            self._listener = await asyncio.start_server(
                self._handle_telnet,
                self.scenario.bind_host,
                self.scenario.bind_port,
            )
            port = self._listener.sockets[0].getsockname()[1]
            fingerprint = None
            public_key = None
        return CliMockReady(
            result_key=CLI_MOCK_RESULT_KEY,
            scenario_id=self.scenario.scenario_id,
            protocol=self.scenario.protocol,
            pid=os.getpid(),
            bind_host=self.scenario.bind_host,
            bind_port=port,
            host_key_fingerprint=fingerprint,
            host_public_key_openssh=public_key,
            v1_ui_exposed=CLI_MOCK_V1_UI_EXPOSED,
        )

    async def _handle_telnet(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        self.state.connections += 1
        if self.state.connections > self.scenario.max_connections:
            writer.close()
            await writer.wait_closed()
            return
        self._telnet_writers.add(writer)
        parser = _TelnetInputParser()
        try:
            await asyncio.sleep(self.scenario.banner_delay_ms / 1000)
            writer.write(
                bytes((255, 251, 1))
                + self.telnet_wire(self.scenario.banner + self.scenario.username_prompt)
            )
            await writer.drain()
            if self.scenario.close_after_banner:
                self.state.closed_connections += 1
                return
            username = await self._read_telnet_line(reader, parser)
            writer.write(self.telnet_wire(self.scenario.password_prompt))
            await writer.drain()
            password = await self._read_telnet_line(reader, parser)
            self.state.authentication_attempts += 1
            await asyncio.sleep(self.scenario.auth_delay_ms / 1000)
            accepted = hmac.compare_digest(
                username.decode(self.scenario.encoding, errors="replace"), self.username
            ) and hmac.compare_digest(password, bytes(self.password))
            if not accepted:
                return
            self.state.authentication_successes += 1
            writer.write(self.telnet_wire(self.scenario.prompt))
            await writer.drain()
            while True:
                raw_command = await self._read_telnet_line(reader, parser)
                command = raw_command.decode(self.scenario.encoding, errors="replace")
                rule = self.record_command(command)
                await asyncio.sleep(rule.delay_ms / 1000)
                prefix = command + "\n" if self.scenario.echo_commands else ""
                response = prefix + rule.response + "\n"
                writer.write(self.telnet_wire(response))
                if rule.close_after_response:
                    self.state.closed_connections += 1
                    await writer.drain()
                    return
                writer.write(self.telnet_wire(self.scenario.prompt))
                await writer.drain()
        except (ConnectionError, asyncio.IncompleteReadError):
            return
        finally:
            self._telnet_writers.discard(writer)
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionError, OSError):
                pass

    @staticmethod
    async def _read_telnet_line(reader: asyncio.StreamReader, parser: _TelnetInputParser) -> bytes:
        while True:
            chunk = await reader.read(8_192)
            if not chunk:
                raise ConnectionError("Telnet mock peer closed")
            lines = parser.feed(chunk)
            if lines:
                return lines[0]

    async def stop(self) -> CliMockSnapshot:
        listener = self._listener
        self._listener = None
        if listener is not None:
            listener.close()
            await listener.wait_closed()
        for connection in tuple(self._ssh_connections):
            connection.close()
        if self._ssh_connections:
            await asyncio.gather(
                *(connection.wait_closed() for connection in self._ssh_connections),
                return_exceptions=True,
            )
        for writer in tuple(self._telnet_writers):
            writer.close()
        if self._telnet_writers:
            await asyncio.gather(
                *(writer.wait_closed() for writer in self._telnet_writers),
                return_exceptions=True,
            )
        for index in range(len(self.password)):
            self.password[index] = 0
        return CliMockSnapshot(
            result_key=CLI_MOCK_RESULT_KEY,
            scenario_id=self.scenario.scenario_id,
            protocol=self.scenario.protocol,
            pid=os.getpid(),
            connections=self.state.connections,
            authentication_attempts=self.state.authentication_attempts,
            authentication_successes=self.state.authentication_successes,
            commands=tuple(self.state.commands),
            closed_connections=self.state.closed_connections,
        )


async def run_mock_worker(payload: dict[str, Any]) -> tuple[_CliMockRuntime, CliMockReady]:
    if set(payload) != {"credential", "scenario"}:
        raise CliMockServerError(
            "CLI_MOCK_BOOTSTRAP_INVALID", "CLI mock worker bootstrap shape is invalid."
        )
    credential = payload["credential"]
    scenario_payload = payload["scenario"]
    if (
        not isinstance(credential, dict)
        or set(credential) != {"password_b64", "username"}
        or not isinstance(scenario_payload, dict)
    ):
        raise CliMockServerError(
            "CLI_MOCK_BOOTSTRAP_INVALID", "CLI mock worker credential shape is invalid."
        )
    try:
        password = bytearray(base64.b64decode(credential["password_b64"], validate=True))
    except (TypeError, ValueError):
        raise CliMockServerError(
            "CLI_MOCK_BOOTSTRAP_INVALID", "CLI mock worker password encoding is invalid."
        ) from None
    if not password:
        raise CliMockServerError("CLI_MOCK_BOOTSTRAP_INVALID", "CLI mock worker password is empty.")
    scenario = CliMockScenario.from_dict(scenario_payload)
    runtime = _CliMockRuntime(scenario, str(credential["username"]), password)
    ready = await runtime.start()
    return runtime, ready
