from __future__ import annotations

import ast
import json
import os
import socket
import subprocess
import sys
import threading
import unittest
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any
from urllib.parse import urlsplit

_ROOT = Path(__file__).resolve().parents[1]
_TOKEN = "command-cli-bootstrap-token-0000000000000001"


@dataclass(frozen=True, slots=True)
class _Request:
    method: str
    target: str
    headers: dict[str, str]
    body: dict[str, Any]


class _ApiSpy:
    def __init__(self) -> None:
        self.requests: list[_Request] = []
        self._lock = threading.Lock()
        spy = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            server_version = "NetVerifyCliSpy/1"
            sys_version = ""

            def do_GET(self) -> None:
                self._handle()

            def do_POST(self) -> None:
                self._handle()

            def _handle(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                content = self.rfile.read(length)
                body = {} if not content else json.loads(content)
                request = _Request(
                    method=self.command,
                    target=self.path,
                    headers={key.lower(): value for key, value in self.headers.items()},
                    body=body,
                )
                with spy._lock:
                    spy.requests.append(request)
                status, payload, headers = spy._response(request)
                encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.send_header("Connection", "close")
                for name, value in headers.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(encoded)

            def log_message(self, format: str, *args: object) -> None:
                del format, args

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self) -> str:
        host, port = self.server.server_address[:2]
        return f"http://{host}:{port}"

    def close(self) -> None:
        self.server.shutdown()
        self.thread.join(timeout=5)
        self.server.server_close()

    def _response(self, request: _Request) -> tuple[int, dict[str, object], dict[str, str]]:
        path = urlsplit(request.target).path
        if path == "/v1/health":
            return 200, {"health": {"status": "READY"}}, {}
        if path == "/v1/capabilities":
            return 200, {"items": [{"id": "CAP.CORE.COMMAND.CLI"}]}, {}
        if path == "/v1/projects":
            return 200, {"items": [{"id": "project-1"}], "next_cursor": None}, {}
        if path == "/v1/scenarios:validate":
            return 200, {"validation": {"valid": True}}, {}
        if path == "/v1/preflight":
            return 200, {"preflight": {"ready": True}}, {}
        if path == "/v1/runs" and request.method == "POST":
            return 201, {"run": {"id": "run-wait", "state": "RUNNING", "state_version": 2}}, {}
        if path == "/v1/runs/run-wait":
            return 200, {"run": {"id": "run-wait", "state": "PASSED", "state_version": 3}}, {}
        if path == "/v1/runs/cancel-run" and request.method == "GET":
            return (
                200,
                {"run": {"id": "cancel-run", "state": "RUNNING", "state_version": 7}},
                {"ETag": '"7"'},
            )
        if path == "/v1/runs/cancel-run:cancel":
            return (
                200,
                {"run": {"id": "cancel-run", "state": "CANCELLED", "state_version": 8}},
                {"ETag": '"8"'},
            )
        if path.startswith("/v1/runs/state-"):
            state = path.removeprefix("/v1/runs/state-").upper().replace("-", "_")
            return (
                200,
                {"run": {"id": path.rsplit("/", 1)[-1], "state": state, "state_version": 1}},
                {},
            )
        if path == "/v1/runs/api-usage":
            return (
                404,
                {"error": {"code": "RUN_NOT_FOUND", "safe_message": "run does not exist"}},
                {},
            )
        if path == "/v1/runs/server-error":
            return (
                503,
                {"error": {"code": "API_UNAVAILABLE", "safe_message": "temporarily unavailable"}},
                {},
            )
        if path == "/v1/listeners/listener-profile" and request.method == "GET":
            return (
                200,
                {"listener": {"id": "listener-profile", "state_version": 2}},
                {"ETag": '"2"'},
            )
        if path in {
            "/v1/listeners/listener-profile:start",
            "/v1/listeners/listener-profile:stop",
        }:
            return (
                200,
                {"listener": {"id": "listener-profile", "state_version": 3}},
                {"ETag": '"3"'},
            )
        if path == "/v1/exports":
            return 202, {"job": {"id": "export-job", "kind": "bundle"}}, {}
        return (
            404,
            {"error": {"code": "ROUTE_NOT_FOUND", "safe_message": "route does not exist"}},
            {},
        )


class _Completed:
    def __init__(self, process: subprocess.CompletedProcess[str]) -> None:
        self.code = process.returncode
        self.stdout = process.stdout
        self.stderr = process.stderr

    def json(self) -> dict[str, Any]:
        value = self.stdout if self.stdout else self.stderr
        return json.loads(value)


def _run_cli(
    arguments: list[str],
    *,
    api_url: str,
    provide_token: bool = True,
) -> _Completed:
    environment = os.environ.copy()
    environment["NVS_API_URL"] = api_url
    environment["PYTHONUTF8"] = "1"
    if provide_token:
        environment["NVS_BOOTSTRAP_TOKEN_STDIN"] = "1"
    else:
        environment.pop("NVS_BOOTSTRAP_TOKEN_STDIN", None)
        environment.pop("NVS_BOOTSTRAP_TOKEN_FD", None)
    process = subprocess.run(
        [sys.executable, "-m", "netverify.cli", *arguments],
        cwd=_ROOT,
        env=environment,
        input=_TOKEN if provide_token else None,
        text=True,
        capture_output=True,
        timeout=10,
        check=False,
    )
    return _Completed(process)


class CommandCliAcceptanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.spy = _ApiSpy()
        cls.temporary = TemporaryDirectory()
        cls.scenario_path = Path(cls.temporary.name) / "scenario.yaml"
        cls.scenario_path.write_text(
            'schema_version: "1.0"\nid: cli-acceptance\n',
            encoding="utf-8",
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.spy.close()
        cls.temporary.cleanup()

    def setUp(self) -> None:
        self.spy.requests.clear()

    def _command(self, arguments: list[str]) -> tuple[_Completed, list[_Request]]:
        before = len(self.spy.requests)
        completed = _run_cli(arguments, api_url=self.spy.url)
        requests = self.spy.requests[before:]
        self.assertNotIn(_TOKEN, completed.stdout)
        self.assertNotIn(_TOKEN, completed.stderr)
        for request in requests:
            self.assertEqual(request.headers["authorization"], f"Bearer {_TOKEN}")
            self.assertGreater(int(request.headers["x-netverify-process-id"]), 0)
            self.assertTrue(request.headers["x-request-id"].startswith("cli-"))
            if request.method == "POST":
                self.assertIn("idempotency-key", request.headers)
                self.assertIn(request.headers["x-request-id"], request.headers["idempotency-key"])
        return completed, requests

    def test_every_documented_command_uses_only_the_local_api_contract(self) -> None:
        cases = (
            (["engine", "health"], [("GET", "/v1/health")], 0),
            (["capability", "list"], [("GET", "/v1/capabilities")], 0),
            (["project", "list", "--limit", "2"], [("GET", "/v1/projects?limit=2")], 0),
            (
                ["scenario", "validate", str(self.scenario_path)],
                [("POST", "/v1/scenarios:validate")],
                0,
            ),
            (
                ["preflight", str(self.scenario_path), "--project", "project-1"],
                [("POST", "/v1/preflight")],
                0,
            ),
            (
                [
                    "run",
                    str(self.scenario_path),
                    "--project",
                    "project-1",
                    "--param",
                    "count=3",
                    "--wait",
                ],
                [("POST", "/v1/runs"), ("GET", "/v1/runs/run-wait")],
                0,
            ),
            (["run", "status", "state-passed"], [("GET", "/v1/runs/state-passed")], 0),
            (
                ["run", "cancel", "cancel-run"],
                [("GET", "/v1/runs/cancel-run"), ("POST", "/v1/runs/cancel-run:cancel")],
                4,
            ),
            (
                ["listener", "start", "listener-profile"],
                [
                    ("GET", "/v1/listeners/listener-profile"),
                    ("POST", "/v1/listeners/listener-profile:start"),
                ],
                0,
            ),
            (
                ["listener", "stop", "listener-profile"],
                [
                    ("GET", "/v1/listeners/listener-profile"),
                    ("POST", "/v1/listeners/listener-profile:stop"),
                ],
                0,
            ),
            (["export", "run-wait", "--format", "bundle"], [("POST", "/v1/exports")], 0),
            (["service", "status"], [("GET", "/v1/health")], 0),
        )

        for arguments, expected_requests, expected_code in cases:
            with self.subTest(command=arguments):
                completed, requests = self._command(arguments)
                self.assertEqual(completed.code, expected_code)
                self.assertEqual(completed.stderr, "")
                self.assertTrue(completed.stdout.endswith("\n"))
                self.assertEqual(
                    [(request.method, request.target) for request in requests],
                    expected_requests,
                )

        run_request = next(request for request in self.spy.requests if request.target == "/v1/runs")
        self.assertEqual(run_request.body["project_id"], "project-1")
        self.assertEqual(run_request.body["parameters"], {"count": "3"})
        self.assertEqual(run_request.body["scenario"], self.scenario_path.read_bytes().decode())
        cancel = next(
            request for request in self.spy.requests if request.target.endswith(":cancel")
        )
        self.assertEqual(cancel.headers["if-match"], '"7"')
        self.assertEqual(cancel.body["expected_state_version"], 7)
        export = next(request for request in self.spy.requests if request.target == "/v1/exports")
        self.assertEqual(export.body, {"format": "bundle", "run_id": "run-wait"})

    def test_exit_codes_stdout_stderr_and_forbidden_commands_are_exact(self) -> None:
        expected = {
            "passed": 0,
            "failed": 1,
            "error": 2,
            "cancelled": 4,
            "aborted": 4,
            "aborted-engine-crash": 4,
            "awaiting-approval": 5,
            "inconclusive": 6,
            "running": 0,
        }
        for state, code in expected.items():
            with self.subTest(state=state):
                completed, _ = self._command(["run", "status", f"state-{state}"])
                self.assertEqual(completed.code, code)
                self.assertEqual(completed.stderr, "")
                self.assertEqual(completed.json()["run"]["state"], state.upper().replace("-", "_"))

        for arguments in (
            ["run", "pause", "run-1"],
            ["run", "resume", "run-1"],
            ["result", "compare", "left", "right"],
            ["export", "run-1", "--format", "csv"],
        ):
            with self.subTest(forbidden=arguments):
                completed = _run_cli(arguments, api_url=self.spy.url)
                self.assertEqual(completed.code, 3)
                self.assertEqual(completed.stdout, "")
                self.assertEqual(completed.json()["error"]["code"], "CLI_USAGE_ERROR")

        api_usage, _ = self._command(["run", "status", "api-usage"])
        self.assertEqual(api_usage.code, 3)
        self.assertEqual(api_usage.stdout, "")
        self.assertEqual(api_usage.json()["error"]["code"], "RUN_NOT_FOUND")
        server_error, _ = self._command(["run", "status", "server-error"])
        self.assertEqual(server_error.code, 2)
        self.assertEqual(server_error.stdout, "")
        self.assertEqual(server_error.json()["error"]["code"], "API_UNAVAILABLE")

        missing_token = _run_cli(
            ["engine", "health"],
            api_url=self.spy.url,
            provide_token=False,
        )
        self.assertEqual(missing_token.code, 3)
        self.assertEqual(missing_token.stdout, "")
        self.assertEqual(missing_token.json()["error"]["code"], "CLI_CONFIG_INVALID")

        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.bind(("127.0.0.1", 0))
        unused_port = probe.getsockname()[1]
        probe.close()
        transport = _run_cli(
            ["engine", "health"],
            api_url=f"http://127.0.0.1:{unused_port}",
        )
        self.assertEqual(transport.code, 2)
        self.assertEqual(transport.stdout, "")
        self.assertEqual(transport.json()["error"]["code"], "CLI_TRANSPORT_ERROR")

    def test_cli_import_boundary_has_no_storage_vault_protocol_or_server_access(self) -> None:
        forbidden = (
            "netverify.storage",
            "netverify.security",
            "netverify.netconf",
            "netverify.snmp",
            "netverify.syslog",
            "netverify.api.server",
        )
        imported: set[str] = set()
        for path in (_ROOT / "src/netverify/cli").glob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imported.update(alias.name for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module is not None:
                    imported.add(node.module)
        for prefix in forbidden:
            self.assertFalse(
                any(module == prefix or module.startswith(f"{prefix}.") for module in imported),
                (prefix, imported),
            )


if __name__ == "__main__":
    unittest.main()
