from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import socket
import struct
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from netverify.api import (
    BootstrapTokenAuthority,
    LocalApiApplication,
    LocalApiServer,
    RepositoryApiRuntime,
)
from netverify.engine import RepositoryProjectDeviceService, RepositoryRunStateService
from netverify.storage import SqliteRepository, new_uuid7

_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class _IdSequence:
    def __init__(self, start: int = 1) -> None:
        self._next = start

    def __call__(self) -> str:
        sequence = self._next
        self._next += 1
        return new_uuid7(
            unix_ms=1_720_900_000_000 + sequence,
            random_bits=sequence,
        )


class ApiWebSocketTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary_directory = TemporaryDirectory()
        self.repository = SqliteRepository(
            Path(self._temporary_directory.name) / "api-websocket.sqlite3"
        )
        self.auth = BootstrapTokenAuthority(
            clock_ns=lambda: 1_720_900_000_000_000_000,
            token_factory=lambda: "websocket-bootstrap-token-000000000001",
        )
        self.credential = self.auth.issue(process_id=os.getpid(), ttl_seconds=60)
        self.runtime = RepositoryApiRuntime(
            self.repository,
            id_factory=_IdSequence(100),
            clock_ns=lambda: 1_720_900_000_000_000_000,
        )
        self.application = LocalApiApplication(
            auth=self.auth,
            inventory=RepositoryProjectDeviceService(
                self.repository,
                id_factory=_IdSequence(1),
            ),
            runs=RepositoryRunStateService(
                self.repository,
                id_factory=_IdSequence(50),
            ),
            runtime=self.runtime,
            cursor_secret=b"websocket-cursor-secret-32-bytes!!",
        )
        self.server = LocalApiServer(self.application).start()

    def tearDown(self) -> None:
        self.server.close()
        self.repository.close()
        self._temporary_directory.cleanup()

    def _connect(self, target: str, *, authenticated: bool = True):
        host, port = self.server.address
        connection = socket.create_connection((host, port), timeout=5)
        connection.settimeout(5)
        key = base64.b64encode(b"0123456789abcdef").decode()
        headers = [
            f"GET {target} HTTP/1.1",
            f"Host: {host}:{port}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            "Sec-WebSocket-Version: 13",
            f"Sec-WebSocket-Key: {key}",
        ]
        if authenticated:
            headers.extend(
                [
                    f"Authorization: Bearer {self.credential.token}",
                    f"X-NetVerify-Process-ID: {self.credential.process_id}",
                ]
            )
        connection.sendall(("\r\n".join(headers) + "\r\n\r\n").encode())
        response = _recv_until(connection, b"\r\n\r\n")
        if b"101 Switching Protocols" not in response:
            header, body = response.split(b"\r\n\r\n", 1)
            content_length = next(
                int(line.split(b":", 1)[1].strip())
                for line in header.split(b"\r\n")
                if line.lower().startswith(b"content-length:")
            )
            if len(body) < content_length:
                body += _recv_exact(connection, content_length - len(body))
            response = header + b"\r\n\r\n" + body
        return connection, key, response

    def _query(self, target: str):
        host, port = self.server.address
        connection = http.client.HTTPConnection(host, port, timeout=5)
        try:
            connection.request(
                "GET",
                target,
                headers={
                    "Authorization": f"Bearer {self.credential.token}",
                    "X-NetVerify-Process-ID": str(self.credential.process_id),
                },
            )
            response = connection.getresponse()
            return response.status, json.loads(response.read())
        finally:
            connection.close()

    def test_real_websocket_preserves_priority_and_reports_bulk_sampling(self) -> None:
        self.application.publish_event(
            event_class="bulk",
            kind="counter.update",
            payload={"value": 1},
        )
        self.application.publish_event(
            event_class="bulk",
            kind="counter.update",
            payload={"value": 2},
        )
        self.application.publish_event(
            event_class="error",
            kind="run.error",
            payload={"code": "TOOL_ERROR"},
        )

        connection, key, response = self._connect("/v1/events/stream?max_buffer=2")
        try:
            expected_accept = base64.b64encode(
                hashlib.sha1(f"{key}{_GUID}".encode()).digest()
            ).decode()
            self.assertIn(b"101 Switching Protocols", response)
            self.assertIn(f"Sec-WebSocket-Accept: {expected_accept}".encode(), response)

            opcode, payload = _read_server_frame(connection)
            message = json.loads(payload)
            self.assertEqual(opcode, 0x1)
            self.assertEqual(len(message["events"]), 2)
            self.assertIn(
                "error",
                [event["event_class"] for event in message["events"]],
            )
            self.assertEqual(message["dropped_bulk_count"], 1)

            self.application.publish_event(
                event_class="assertion",
                kind="assertion.result",
                payload={"state": "FAILED"},
            )
            status, restored = self._query(f"/v1/events?cursor={message['next_cursor']}&limit=10")
            self.assertEqual(status, 200)
            self.assertEqual(
                [item["kind"] for item in restored["items"]],
                ["assertion.result"],
            )
            _send_masked_frame(connection, 0x8, struct.pack("!H", 1000))
        finally:
            connection.close()

    def test_websocket_auth_failure_is_generic_and_reveals_no_event_state(self) -> None:
        self.application.publish_event(
            event_class="control",
            kind="secret.fixture",
            payload={"present": True},
        )

        connection, _, response = self._connect(
            "/v1/events/stream?max_buffer=2",
            authenticated=False,
        )
        try:
            self.assertIn(b"401 Unauthorized", response)
            body = json.loads(response.split(b"\r\n\r\n", 1)[1])
            self.assertEqual(body["error"]["code"], "AUTHENTICATION_FAILED")
            self.assertNotIn(b"secret.fixture", response)
        finally:
            connection.close()

    def test_normal_http_request_cannot_downgrade_the_stream_route(self) -> None:
        status, body = self._query("/v1/events/stream")

        self.assertEqual(status, 426)
        self.assertEqual(body["error"]["code"], "WEBSOCKET_UPGRADE_REQUIRED")


def _recv_until(connection: socket.socket, marker: bytes) -> bytes:
    result = bytearray()
    while marker not in result:
        chunk = connection.recv(4096)
        if not chunk:
            break
        result.extend(chunk)
    return bytes(result)


def _read_server_frame(connection: socket.socket) -> tuple[int, bytes]:
    header = _recv_exact(connection, 2)
    first, second = header
    if second & 0x80:
        raise AssertionError("server frames must not be masked")
    length = second & 0x7F
    if length == 126:
        length = struct.unpack("!H", _recv_exact(connection, 2))[0]
    elif length == 127:
        length = struct.unpack("!Q", _recv_exact(connection, 8))[0]
    return first & 0x0F, _recv_exact(connection, length)


def _send_masked_frame(connection: socket.socket, opcode: int, payload: bytes) -> None:
    mask = b"\x01\x02\x03\x04"
    masked = bytes(value ^ mask[index % 4] for index, value in enumerate(payload))
    if len(payload) >= 126:
        raise ValueError("test helper supports only short client frames")
    connection.sendall(bytes((0x80 | opcode, 0x80 | len(payload))) + mask + masked)


def _recv_exact(connection: socket.socket, length: int) -> bytes:
    result = bytearray()
    while len(result) < length:
        chunk = connection.recv(length - len(result))
        if not chunk:
            raise ConnectionError("peer closed")
        result.extend(chunk)
    return bytes(result)


if __name__ == "__main__":
    unittest.main()
