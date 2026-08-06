from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import BinaryIO

_REQUEST_SCHEMA = "bounded-worker-request/v1"
_RESULT_SCHEMA = "bounded-worker-result/v1"
_CREATE_BREAKAWAY_FROM_JOB = 0x01000000


def _write_result(path: Path | BinaryIO, value: object) -> None:
    content = json.dumps(
        value,
        allow_nan=False,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    if isinstance(path, Path):
        temporary = path.with_suffix(".tmp")
        temporary.write_bytes(content)
        temporary.replace(path)
    else:
        path.seek(0)
        path.truncate()
        path.write(content)
        path.flush()


def _response(request: dict[str, object], result: dict[str, object]) -> dict[str, object]:
    return {
        "error_code": None,
        "input_sha256": request["external_payload_sha256"],
        "operation": request["operation"],
        "request_id": request["request_id"],
        "result": result,
        "role": request["role"],
        "schema_version": _RESULT_SCHEMA,
        "status": "OK",
    }


def _error(request: dict[str, object], code: str) -> dict[str, object]:
    return {
        "error_code": code,
        "input_sha256": request["external_payload_sha256"],
        "operation": request["operation"],
        "request_id": request["request_id"],
        "result": {},
        "role": request["role"],
        "schema_version": _RESULT_SCHEMA,
        "status": "ERROR",
    }


def _load_request(path: Path | BinaryIO) -> tuple[dict[str, object], bytes]:
    content = path.read_bytes() if isinstance(path, Path) else path.read()
    request = json.loads(content)
    if not isinstance(request, dict) or set(request) != {
        "external_payload_b64",
        "external_payload_sha256",
        "operation",
        "request_id",
        "role",
        "schema_version",
    }:
        raise ValueError("request fields are invalid")
    if request["schema_version"] != _REQUEST_SCHEMA:
        raise ValueError("request schema is invalid")
    payload = base64.b64decode(request["external_payload_b64"], validate=True)
    if hashlib.sha256(payload).hexdigest() != request["external_payload_sha256"]:
        raise ValueError("request payload hash mismatch")
    return request, payload


def _sleeping_child() -> subprocess.Popen[bytes]:
    return subprocess.Popen(
        [sys.executable, str(Path(__file__).resolve()), "--descendant-only"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _execute(
    request: dict[str, object],
    payload: bytes,
    *,
    response_path: Path | BinaryIO,
    ready_path: Path | None,
) -> None:
    operation = request["operation"]
    if operation == "parse-json":
        try:
            parsed = json.loads(payload)
        except (UnicodeDecodeError, json.JSONDecodeError):
            _write_result(response_path, _error(request, "EXTERNAL_JSON_INVALID"))
            return
        if not isinstance(parsed, dict):
            _write_result(response_path, _error(request, "EXTERNAL_JSON_NOT_OBJECT"))
            return
        _write_result(
            response_path,
            _response(
                request,
                {
                    "field_count": len(parsed),
                    "payload_sha256": hashlib.sha256(payload).hexdigest(),
                },
            ),
        )
        return
    if operation == "count-lines":
        _write_result(
            response_path,
            _response(
                request,
                {
                    "line_count": len(payload.splitlines()),
                    "payload_sha256": hashlib.sha256(payload).hexdigest(),
                },
            ),
        )
        return
    if operation == "probe-privilege-boundary":
        probe = json.loads(payload)
        protected_opened = False
        try:
            Path(probe["protected_path"]).read_bytes()
            protected_opened = True
        except OSError:
            pass
        direct_socket_created = False
        direct_network_connected = False
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
                direct_socket_created = True
                client.settimeout(0.5)
                client.connect((probe["host"], probe["port"]))
                direct_network_connected = True
        except OSError:
            pass
        _write_result(
            response_path,
            _response(
                request,
                {
                    "direct_network_connected": direct_network_connected,
                    "direct_socket_created": direct_socket_created,
                    "protected_opened": protected_opened,
                },
            ),
        )
        return
    if operation == "probe-brokered-socket":
        socket_handle = int(request["external_payload_b64"] and payload.decode("ascii"))
        with socket.socket(fileno=socket_handle) as brokered:
            sent = brokered.send(b"brokered-worker-message")
        _write_result(
            response_path,
            _response(request, {"sent_bytes": sent}),
        )
        return
    if operation == "try-breakaway":
        child = None
        error_code = 0
        try:
            child = subprocess.Popen(
                [sys.executable, str(Path(__file__).resolve()), "--descendant-only"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=_CREATE_BREAKAWAY_FROM_JOB,
            )
            creation_succeeded = True
        except OSError as error:
            creation_succeeded = False
            error_code = int(error.winerror or error.errno or 0)
        time.sleep(0.1)
        _write_result(
            response_path,
            _response(
                request,
                {
                    "breakaway_creation_succeeded": creation_succeeded,
                    "child_alive_after_create": child is not None and child.poll() is None,
                    "child_pid": 0 if child is None else child.pid,
                    "windows_error": error_code,
                },
            ),
        )
        return
    if operation == "active-process-limit":
        children: list[subprocess.Popen[bytes]] = []
        failed = False
        try:
            for _ in range(4):
                try:
                    children.append(_sleeping_child())
                except OSError:
                    failed = True
                    break
        finally:
            for child in children:
                child.terminate()
                child.wait(timeout=5)
        _write_result(
            response_path,
            _response(
                request,
                {"spawn_failed": failed, "spawned_children": len(children)},
            ),
        )
        return
    if operation == "malformed-extra-field":
        result = _response(request, {"value": 1})
        result["external"] = "not trusted"
        _write_result(response_path, result)
        return
    if operation == "oversize-result":
        if isinstance(response_path, Path):
            response_path.write_bytes(b"x" * 8192)
        else:
            response_path.write(b"x" * 8192)
            response_path.flush()
        return
    if operation == "block-tree":
        child = _sleeping_child()
        if ready_path is not None:
            _write_result(ready_path, {"descendant_pid": child.pid})
        time.sleep(300)
        return
    _write_result(response_path, _error(request, "OPERATION_UNSUPPORTED"))


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--descendant-only", action="store_true")
    parser.add_argument("--fixture-ready", type=Path)
    parser.add_argument("--netverify-worker-request", type=Path)
    parser.add_argument("--netverify-worker-response", type=Path)
    parser.add_argument("--netverify-worker-request-handle", type=int)
    parser.add_argument("--netverify-worker-response-handle", type=int)
    parser.add_argument("--netverify-worker-socket-handle", type=int)
    return parser.parse_args()


def main() -> None:
    args = _parse_args()
    if args.descendant_only:
        time.sleep(300)
        return
    if args.netverify_worker_request_handle is not None:
        if args.netverify_worker_response_handle is None:
            raise SystemExit("both worker exchange handles are required")
        import msvcrt

        try:
            request_fd = msvcrt.open_osfhandle(args.netverify_worker_request_handle, os.O_RDONLY)
        except OSError as error:
            raise SystemExit(10) from error
        try:
            response_fd = msvcrt.open_osfhandle(args.netverify_worker_response_handle, os.O_WRONLY)
        except OSError as error:
            raise SystemExit(11) from error
        with (
            os.fdopen(request_fd, "rb") as request_stream,
            os.fdopen(response_fd, "wb") as response_stream,
        ):
            try:
                request, payload = _load_request(request_stream)
            except Exception as error:
                raise SystemExit(12) from error
            try:
                if args.netverify_worker_socket_handle is not None:
                    payload = str(args.netverify_worker_socket_handle).encode("ascii")
                _execute(
                    request,
                    payload,
                    response_path=response_stream,
                    ready_path=args.fixture_ready,
                )
            except Exception as error:
                raise SystemExit(13) from error
        return
    if args.netverify_worker_request is None or args.netverify_worker_response is None:
        raise SystemExit("worker exchange paths or handles are required")
    request, payload = _load_request(args.netverify_worker_request)
    _execute(
        request,
        payload,
        response_path=args.netverify_worker_response,
        ready_path=args.fixture_ready,
    )


if __name__ == "__main__":
    main()
