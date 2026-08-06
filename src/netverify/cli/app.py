"""Documented API-backed NetVerify Studio command surface."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NoReturn
from urllib.parse import quote, urlencode

from .client import CliApiResponse, CliClientError, LocalApiClient, read_inherited_bootstrap_token

_MAX_INPUT_BYTES = 1024 * 1024
_RUN_EXIT_CODES = {
    "PASSED": 0,
    "FAILED": 1,
    "ERROR": 2,
    "CANCELLED": 4,
    "ABORTED": 4,
    "ABORTED_ENGINE_CRASH": 4,
    "AWAITING_APPROVAL": 5,
    "INCONCLUSIVE": 6,
}
_WAIT_STATES = frozenset(
    {
        "PASSED",
        "FAILED",
        "ERROR",
        "CANCELLED",
        "ABORTED",
        "ABORTED_ENGINE_CRASH",
        "AWAITING_APPROVAL",
        "INCONCLUSIVE",
    }
)


class CliUsageError(ValueError):
    pass


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        raise CliUsageError(message)


@dataclass(frozen=True, slots=True)
class _Outcome:
    code: int
    payload: dict[str, Any]
    error: bool = False


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="nvs", description="NetVerify Studio Local API command client")
    commands = parser.add_subparsers(dest="command", required=True)

    engine = commands.add_parser("engine")
    engine.add_subparsers(dest="engine_command", required=True).add_parser("health")

    capability = commands.add_parser("capability")
    capability.add_subparsers(dest="capability_command", required=True).add_parser("list")

    project = commands.add_parser("project")
    project_list = project.add_subparsers(dest="project_command", required=True).add_parser("list")
    project_list.add_argument("--cursor")
    project_list.add_argument("--limit", type=int, default=200)

    scenario = commands.add_parser("scenario")
    scenario_validate = scenario.add_subparsers(dest="scenario_command", required=True).add_parser(
        "validate"
    )
    scenario_validate.add_argument("file")

    preflight = commands.add_parser("preflight")
    preflight.add_argument("scenario")
    preflight.add_argument("--project", required=True)

    run = commands.add_parser("run")
    run.add_argument("target")
    run.add_argument("operand", nargs="?")
    run.add_argument("--project")
    run.add_argument("--param", action="append", default=[])
    run.add_argument("--wait", action="store_true")

    listener = commands.add_parser("listener")
    listener.add_argument("action", choices=("start", "stop"))
    listener.add_argument("profile")

    export = commands.add_parser("export")
    export.add_argument("run_id")
    export.add_argument("--format", choices=("bundle",), required=True)

    service = commands.add_parser("service")
    service.add_subparsers(dest="service_command", required=True).add_parser("status")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    try:
        args = build_parser().parse_args(argv)
        outcome = _execute(args)
    except CliUsageError as cause:
        outcome = _Outcome(3, _problem("CLI_USAGE_ERROR", str(cause)), error=True)
    except CliClientError as cause:
        outcome = _Outcome(
            3 if cause.code == "CLI_CONFIG_INVALID" else 2,
            _problem(cause.code, str(cause)),
            error=True,
        )
    except (OSError, UnicodeError) as cause:
        del cause
        outcome = _Outcome(
            3,
            _problem("CLI_CONFIG_INVALID", "an input file could not be read"),
            error=True,
        )
    stream = sys.stderr if outcome.error else sys.stdout
    stream.write(_canonical_json(outcome.payload) + "\n")
    return outcome.code


def _execute(args: argparse.Namespace) -> _Outcome:
    api_url = os.environ.get("NVS_API_URL", "")
    token = read_inherited_bootstrap_token()
    client = LocalApiClient(api_url, token)

    if args.command == "engine":
        return _from_response(client.request("GET", "/v1/health"))
    if args.command == "capability":
        return _from_response(client.request("GET", "/v1/capabilities"))
    if args.command == "project":
        if not 1 <= args.limit <= 200:
            raise CliUsageError("--limit must be between 1 and 200")
        query: dict[str, object] = {"limit": args.limit}
        if args.cursor is not None:
            query["cursor"] = args.cursor
        return _from_response(client.request("GET", f"/v1/projects?{urlencode(query)}"))
    if args.command == "scenario":
        source = _read_text(args.file)
        return _from_response(
            client.request(
                "POST",
                "/v1/scenarios:validate",
                payload={"source": source, "source_name": Path(args.file).name},
                mutation=True,
            )
        )
    if args.command == "preflight":
        source = _read_text(args.scenario)
        return _from_response(
            client.request(
                "POST",
                "/v1/preflight",
                payload={"project_id": args.project, "scenario": source},
                mutation=True,
            )
        )
    if args.command == "run":
        return _run_command(client, args)
    if args.command == "listener":
        return _listener_command(client, args.action, args.profile)
    if args.command == "export":
        return _from_response(
            client.request(
                "POST",
                "/v1/exports",
                payload={"format": "bundle", "run_id": args.run_id},
                mutation=True,
            )
        )
    if args.command == "service":
        return _from_response(client.request("GET", "/v1/health"))
    raise CliUsageError("unsupported command")


def _run_command(client: LocalApiClient, args: argparse.Namespace) -> _Outcome:
    if args.target == "status":
        if args.operand is None or args.project is not None or args.param or args.wait:
            raise CliUsageError("run status requires exactly one run ID")
        return _from_response(client.request("GET", f"/v1/runs/{quote(args.operand, safe='')}"))
    if args.target == "cancel":
        if args.operand is None or args.project is not None or args.param or args.wait:
            raise CliUsageError("run cancel requires exactly one run ID")
        run_id = quote(args.operand, safe="")
        current = client.request("GET", f"/v1/runs/{run_id}")
        if current.status < 200 or current.status >= 300:
            return _from_response(current)
        version = _state_version(current)
        return _from_response(
            client.request(
                "POST",
                f"/v1/runs/{run_id}:cancel",
                payload={
                    "expected_state_version": version,
                    "reason_code": "CLI_CANCEL_REQUESTED",
                },
                if_match=version,
                mutation=True,
            )
        )
    if args.operand is not None or args.project is None:
        raise CliUsageError("run requires a scenario file and --project")
    source = _read_text(args.target)
    parameters = _parameters(args.param)
    response = client.request(
        "POST",
        "/v1/runs",
        payload={
            "parameters": parameters,
            "project_id": args.project,
            "scenario": source,
            "wait": args.wait,
        },
        mutation=True,
    )
    if response.status < 200 or response.status >= 300 or not args.wait:
        return _from_response(response)
    run_id = _run_id(response)
    state = _run_state(response.body)
    deadline = time.monotonic() + _wait_timeout()
    while state not in _WAIT_STATES:
        if time.monotonic() >= deadline:
            raise CliClientError("CLI_TRANSPORT_ERROR", "run wait deadline expired")
        time.sleep(0.05)
        response = client.request("GET", f"/v1/runs/{quote(run_id, safe='')}")
        if response.status < 200 or response.status >= 300:
            return _from_response(response)
        state = _run_state(response.body)
    return _from_response(response)


def _listener_command(client: LocalApiClient, action: str, profile: str) -> _Outcome:
    listener_id = quote(profile, safe="")
    current = client.request("GET", f"/v1/listeners/{listener_id}")
    if current.status < 200 or current.status >= 300:
        return _from_response(current)
    version = _state_version(current, resource="listener")
    return _from_response(
        client.request(
            "POST",
            f"/v1/listeners/{listener_id}:{action}",
            payload={"expected_state_version": version},
            if_match=version,
            mutation=True,
        )
    )


def _from_response(response: CliApiResponse) -> _Outcome:
    if response.status < 200 or response.status >= 300:
        usage_statuses = {400, 401, 403, 404, 422}
        return _Outcome(
            3 if response.status in usage_statuses else 2,
            response.body,
            error=True,
        )
    state = _run_state(response.body)
    return _Outcome(_RUN_EXIT_CODES.get(state, 0), response.body)


def _state_version(response: CliApiResponse, *, resource: str = "run") -> int:
    record = response.body.get(resource)
    value = record.get("state_version") if isinstance(record, dict) else None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise CliClientError(
            "CLI_API_RESPONSE_INVALID",
            f"Local API {resource} response has no valid state_version",
        )
    return value


def _run_id(response: CliApiResponse) -> str:
    record = response.body.get("run")
    value = record.get("id") if isinstance(record, dict) else None
    if not isinstance(value, str) or not value:
        raise CliClientError("CLI_API_RESPONSE_INVALID", "Local API response has no Run ID")
    return value


def _run_state(payload: dict[str, Any]) -> str | None:
    record = payload.get("run")
    if isinstance(record, dict) and isinstance(record.get("state"), str):
        return record["state"]
    verdict = payload.get("verdict")
    return verdict if isinstance(verdict, str) else None


def _parameters(values: list[str]) -> dict[str, str]:
    result: dict[str, str] = {}
    for value in values:
        key, separator, item = value.partition("=")
        if not separator or not key or key != key.strip() or not item or key in result:
            raise CliUsageError("--param values must be unique non-empty key=value pairs")
        result[key] = item
    return result


def _read_text(path_value: str) -> str:
    path = Path(path_value)
    content = path.read_bytes()
    if not content or len(content) > _MAX_INPUT_BYTES:
        raise CliUsageError("input file must contain between 1 byte and 1 MiB")
    try:
        return content.decode("utf-8")
    except UnicodeError as cause:
        raise CliUsageError("input file must be UTF-8") from cause


def _wait_timeout() -> float:
    value = os.environ.get("NVS_WAIT_TIMEOUT_SECONDS", "3600")
    try:
        timeout = float(value)
    except ValueError as cause:
        raise CliClientError("CLI_CONFIG_INVALID", "wait timeout must be numeric") from cause
    if timeout <= 0 or timeout > 86_400:
        raise CliClientError(
            "CLI_CONFIG_INVALID",
            "wait timeout must be between 0 and 86400 seconds",
        )
    return timeout


def _problem(code: str, message: str) -> dict[str, object]:
    return {"error": {"code": code, "safe_message": message}}


def _canonical_json(value: object) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    )
