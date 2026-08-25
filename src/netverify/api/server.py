"""Small standard-library HTTP transport for the loopback Local API."""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import socket
import ssl
import struct
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import TracebackType
from typing import ClassVar

from netverify.api.app import ApiProblem, ApiResponse, LocalApiApplication
from netverify.api.auth import AuthenticationError
from netverify.api.runtime import ApiRuntimeError

_WEBSOCKET_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_MAX_WEBSOCKET_FRAME_BYTES = 1024 * 1024


class LocalApiServer:
    """Own a loopback-only HTTP server in a background thread."""

    def __init__(
        self,
        application: LocalApiApplication,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        if not isinstance(application, LocalApiApplication):
            raise TypeError("application must be LocalApiApplication")
        try:
            address = ipaddress.ip_address(host)
        except ValueError as cause:
            raise ValueError("Local API host must be a loopback IP literal") from cause
        if not address.is_loopback:
            raise ValueError("Local API host must be loopback")
        if address.version != 4:
            raise ValueError("this transport currently requires an IPv4 loopback address")
        if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535:
            raise ValueError("port must be between 0 and 65535")
        handler = _handler_for(application)
        self._server = ThreadingHTTPServer((host, port), handler)
        if ssl_context is not None:
            if not isinstance(ssl_context, ssl.SSLContext):
                self._server.server_close()
                raise TypeError("ssl_context must be SSLContext")
            if ssl_context.verify_mode != ssl.CERT_REQUIRED:
                self._server.server_close()
                raise ValueError("Local API service TLS must require client certificates")
            self._server.socket = ssl_context.wrap_socket(
                self._server.socket,
                server_side=True,
            )
        self._tls_enabled = ssl_context is not None
        self._server.daemon_threads = True
        self._thread: threading.Thread | None = None

    @property
    def address(self) -> tuple[str, int]:
        host, port = self._server.server_address[:2]
        return str(host), int(port)

    @property
    def base_url(self) -> str:
        host, port = self.address
        scheme = "https" if self._tls_enabled else "http"
        return f"{scheme}://{host}:{port}"

    def start(self) -> LocalApiServer:
        if self._thread is not None:
            raise RuntimeError("Local API server has already been started")
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            name="netverify-local-api",
            daemon=True,
        )
        self._thread.start()
        return self

    def close(self) -> None:
        if self._thread is not None:
            self._server.shutdown()
            self._thread.join(timeout=5)
            self._thread = None
        self._server.server_close()

    def __enter__(self) -> LocalApiServer:
        return self.start()

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()


def _handler_for(application: LocalApiApplication) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "NetVerifyLocalAPI/1"
        sys_version = ""
        _application: ClassVar[LocalApiApplication] = application

        def do_GET(self) -> None:
            self._handle()

        def do_POST(self) -> None:
            self._handle()

        def do_PUT(self) -> None:
            self._handle()

        def do_PATCH(self) -> None:
            self._handle()

        def do_DELETE(self) -> None:
            self._handle()

        def _handle(self) -> None:
            if self.headers.get("Upgrade", "").lower() == "websocket":
                self._handle_websocket()
                return
            content_length = self.headers.get("Content-Length", "0")
            try:
                length = int(content_length)
            except ValueError:
                length = -1
            if length < 0 or length > 1024 * 1024:
                response = self._application.handle(
                    method=self.command,
                    target=self.path,
                    headers=dict(self.headers.items()),
                    body=b"\0" * (1024 * 1024 + 1),
                    peer_ip=self.client_address[0],
                    peer_certificate=self._peer_certificate(),
                )
            else:
                body = self.rfile.read(length)
                response = self._application.handle(
                    method=self.command,
                    target=self.path,
                    headers=dict(self.headers.items()),
                    body=body,
                    peer_ip=self.client_address[0],
                    peer_certificate=self._peer_certificate(),
                )
            self._write_json_response(response)

        def _write_json_response(self, response: ApiResponse) -> None:
            binary = isinstance(response.body, bytes)
            encoded = (
                response.body
                if binary
                else json.dumps(
                    response.body,
                    ensure_ascii=False,
                    allow_nan=False,
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode()
            )
            self.send_response(response.status)
            self.send_header(
                "Content-Type",
                response.headers.get("Content-Type", "application/octet-stream")
                if binary
                else "application/json; charset=utf-8",
            )
            self.send_header("Content-Length", str(len(encoded)))
            self.send_header("Connection", "close")
            for name, value in response.headers.items():
                if name.lower() in {"content-type", "content-length", "connection"}:
                    continue
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(encoded)

        def _handle_websocket(self) -> None:
            self.close_connection = True
            key = self.headers.get("Sec-WebSocket-Key", "")
            version = self.headers.get("Sec-WebSocket-Version", "")
            connection_tokens = {
                token.strip().lower() for token in self.headers.get("Connection", "").split(",")
            }
            try:
                decoded_key = base64.b64decode(key, validate=True)
            except (ValueError, UnicodeError):
                decoded_key = b""
            if (
                self.command != "GET"
                or version != "13"
                or "upgrade" not in connection_tokens
                or len(decoded_key) != 16
            ):
                self._write_json_response(
                    self._application.problem_response(
                        ApiProblem(
                            400,
                            "WEBSOCKET_HANDSHAKE_INVALID",
                            "WebSocket handshake is invalid",
                        )
                    )
                )
                return
            try:
                session = self._application.open_event_stream(
                    target=self.path,
                    headers=dict(self.headers.items()),
                    peer_ip=self.client_address[0],
                    peer_certificate=self._peer_certificate(),
                )
            except AuthenticationError:
                self._write_json_response(
                    self._application.problem_response(
                        ApiProblem(
                            401,
                            "AUTHENTICATION_FAILED",
                            "authentication failed",
                            category="authentication",
                        )
                    )
                )
                return
            except ApiProblem as problem:
                self._write_json_response(self._application.problem_response(problem))
                return
            except ApiRuntimeError as error:
                self._write_json_response(
                    self._application.problem_response(
                        ApiProblem(
                            503,
                            error.code,
                            str(error),
                            category="availability",
                            retryable=True,
                        )
                    )
                )
                return

            accept = base64.b64encode(
                hashlib.sha1(f"{key}{_WEBSOCKET_GUID}".encode()).digest()
            ).decode()
            self.send_response(101, "Switching Protocols")
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", accept)
            self.end_headers()
            self.connection.settimeout(0.05)
            try:
                while True:
                    message = session.next_message(timeout=0.1)
                    if message["events"] or message["dropped_bulk_count"]:
                        encoded = json.dumps(
                            message,
                            ensure_ascii=False,
                            allow_nan=False,
                            sort_keys=True,
                            separators=(",", ":"),
                        ).encode()
                        if len(encoded) > _MAX_WEBSOCKET_FRAME_BYTES:
                            _send_websocket_frame(
                                self.connection,
                                0x8,
                                struct.pack("!H", 1009),
                            )
                            break
                        _send_websocket_frame(self.connection, 0x1, encoded)
                    frame = _read_websocket_frame(self.connection)
                    if frame is None:
                        continue
                    opcode, payload = frame
                    if opcode == 0x8:
                        _send_websocket_frame(self.connection, 0x8, payload[:125])
                        break
                    if opcode == 0x9:
                        _send_websocket_frame(self.connection, 0xA, payload[:125])
            except (BrokenPipeError, ConnectionError, OSError):
                pass
            finally:
                session.close()

        def _peer_certificate(self) -> bytes | None:
            if isinstance(self.connection, ssl.SSLSocket):
                certificate = self.connection.getpeercert(binary_form=True)
                return certificate if isinstance(certificate, bytes) else None
            return None

        def log_message(self, format: str, *args: object) -> None:
            return

    return Handler


def _send_websocket_frame(connection: socket.socket, opcode: int, payload: bytes) -> None:
    if len(payload) > _MAX_WEBSOCKET_FRAME_BYTES:
        raise ValueError("WebSocket frame exceeds its hard limit")
    first = 0x80 | opcode
    if len(payload) < 126:
        header = bytes((first, len(payload)))
    elif len(payload) <= 0xFFFF:
        header = bytes((first, 126)) + struct.pack("!H", len(payload))
    else:
        header = bytes((first, 127)) + struct.pack("!Q", len(payload))
    connection.sendall(header + payload)


def _read_websocket_frame(connection: socket.socket) -> tuple[int, bytes] | None:
    try:
        header = connection.recv(2)
    except TimeoutError:
        return None
    if not header:
        raise ConnectionError("WebSocket peer closed")
    if len(header) != 2:
        raise ConnectionError("truncated WebSocket frame")
    first, second = header
    if not first & 0x80 or not second & 0x80:
        raise ConnectionError("invalid client WebSocket frame")
    opcode = first & 0x0F
    length = second & 0x7F
    if length == 126:
        length = struct.unpack("!H", _recv_exact(connection, 2))[0]
    elif length == 127:
        length = struct.unpack("!Q", _recv_exact(connection, 8))[0]
    if length > _MAX_WEBSOCKET_FRAME_BYTES:
        raise ConnectionError("WebSocket frame exceeds its hard limit")
    mask = _recv_exact(connection, 4)
    payload = _recv_exact(connection, length)
    return opcode, bytes(value ^ mask[index % 4] for index, value in enumerate(payload))


def _recv_exact(connection: socket.socket, length: int) -> bytes:
    parts = bytearray()
    while len(parts) < length:
        chunk = connection.recv(length - len(parts))
        if not chunk:
            raise ConnectionError("WebSocket peer closed")
        parts.extend(chunk)
    return bytes(parts)
