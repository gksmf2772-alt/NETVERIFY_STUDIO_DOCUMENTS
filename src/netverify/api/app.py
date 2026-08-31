"""Authenticated `/v1` Local API application over Engine service contracts."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urlsplit

from netverify.api.auth import AuthenticationError, BootstrapTokenAuthority
from netverify.api.runtime import (
    ApiEvent,
    ApiEventStream,
    ApiRuntimeError,
    RepositoryApiRuntime,
    StoredApiResponse,
)
from netverify.api.service_auth import ServiceClientAuthority
from netverify.domain import RunState, StepState
from netverify.engine import (
    AddEndpoint,
    CancelRun,
    CommitInventoryImport,
    ControlService,
    ControlServiceError,
    CreateListener,
    CreateProject,
    CreateRun,
    CreateStepRun,
    DecideRun,
    DryRunInventoryImport,
    InventoryImportService,
    InventoryImportServiceError,
    OpenSession,
    ProjectDeviceService,
    ProjectDeviceServiceError,
    RegisterDevice,
    RunStateService,
    RunStateServiceError,
    TransitionRun,
    TransitionStep,
)
from netverify.evidence import EvidenceService, EvidenceServiceError
from netverify.nms import (
    NmsAlarmError,
    NmsAlarmPage,
    NmsAlarmQuery,
    NmsAlarmQueryService,
    NmsAlarmSeverity,
    NmsAlarmSourceKind,
    NmsAlarmState,
    NmsCapabilityProfileSnapshot,
    NmsDeviceSnapshot,
    NmsEndpointProfileSnapshot,
    NmsInventoryError,
    NmsInventoryPage,
    NmsInventoryQuery,
    NmsInventoryService,
    NmsStatusQueryService,
    NmsStatusResult,
    NmsTimelineError,
    NmsTimelineKind,
    NmsTimelinePage,
    NmsTimelineQuery,
    NmsTimelineQueryService,
)
from netverify.storage import (
    ApiAuditRecord,
    DeviceRecord,
    EndpointRecord,
    EvidenceManifestRecord,
    InventoryImportRecord,
    ListenerRecord,
    ProjectRecord,
    RunRecord,
    SessionRecord,
    StepRunRecord,
)

_MAX_BODY_BYTES = 1024 * 1024
_MAX_PAGE_SIZE = 200
_MUTATION_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


@dataclass(frozen=True, slots=True)
class ApiResponse:
    status: int
    body: Mapping[str, object] | bytes
    headers: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ApiAuditEntry:
    request_id: str
    method: str
    path: str
    outcome: str
    status: int
    error_code: str | None
    at_ns: int
    id: str | None = None
    actor: str | None = None
    prev_hash: str | None = None
    entry_hash: str | None = None


class ApiProblem(RuntimeError):
    def __init__(
        self,
        status: int,
        code: str,
        message: str,
        *,
        category: str = "request",
        retryable: bool = False,
        causes: Sequence[Mapping[str, str]] = (),
        suggestions: Sequence[str] = (),
    ) -> None:
        self.status = status
        self.code = code
        self.category = category
        self.retryable = retryable
        self.causes = tuple(dict(cause) for cause in causes)
        self.suggestions = tuple(suggestions)
        super().__init__(message)


class _IdempotencyLedger:
    def __init__(self, runtime: RepositoryApiRuntime | None = None) -> None:
        self._entries: dict[str, tuple[str, ApiResponse]] = {}
        self._lock = threading.RLock()
        self._runtime = runtime

    def execute(
        self,
        *,
        key: str,
        command_hash: str,
        operation: Callable[[], ApiResponse],
    ) -> tuple[ApiResponse, bool]:
        with self._lock:
            if self._runtime is not None:
                reservation, existing = self._runtime.reserve_command(
                    idempotency_key=key,
                    command_hash=command_hash,
                )
                if existing:
                    if not hmac.compare_digest(reservation.command_hash, command_hash):
                        raise ApiProblem(
                            409,
                            "IDEMPOTENCY_KEY_REUSED",
                            "idempotency key was reused for another command",
                            category="conflict",
                        )
                    if reservation.state != "COMPLETED":
                        raise ApiProblem(
                            409,
                            "COMMAND_IN_PROGRESS",
                            "command outcome is not yet committed; retry later",
                            category="conflict",
                            retryable=True,
                        )
                    stored = self._runtime.response_from_record(reservation)
                    return (
                        ApiResponse(stored.status, stored.body, stored.headers),
                        True,
                    )
                response = operation()
                self._runtime.complete_command(
                    reservation,
                    StoredApiResponse(
                        status=response.status,
                        body=response.body,
                        headers=response.headers,
                    ),
                )
                return response, False
            existing = self._entries.get(key)
            if existing is not None:
                previous_hash, response = existing
                if not hmac.compare_digest(previous_hash, command_hash):
                    raise ApiProblem(
                        409,
                        "IDEMPOTENCY_KEY_REUSED",
                        "idempotency key was reused for another command",
                        category="conflict",
                    )
                return response, True
            response = operation()
            self._entries[key] = (command_hash, response)
            return response, False


class _CursorCodec:
    def __init__(self, secret: bytes | None = None) -> None:
        selected = secrets.token_bytes(32) if secret is None else secret
        if not isinstance(selected, bytes) or len(selected) < 16:
            raise ValueError("cursor secret must contain at least 16 bytes")
        self._secret = selected

    def encode(self, scope: str, record_id: str) -> str:
        payload = json.dumps(
            {"id": record_id, "scope": scope},
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        signature = hmac.digest(self._secret, payload, "sha256")
        return base64.urlsafe_b64encode(payload + signature).rstrip(b"=").decode()

    def decode(self, scope: str, value: str | None) -> str | None:
        if value is None:
            return None
        try:
            padded = value + "=" * (-len(value) % 4)
            packed = base64.urlsafe_b64decode(padded.encode())
            payload, supplied_signature = packed[:-32], packed[-32:]
            expected_signature = hmac.digest(self._secret, payload, "sha256")
            decoded = json.loads(payload)
            valid = (
                len(supplied_signature) == 32
                and hmac.compare_digest(supplied_signature, expected_signature)
                and isinstance(decoded, dict)
                and decoded.get("scope") == scope
                and isinstance(decoded.get("id"), str)
            )
        except (UnicodeError, ValueError, json.JSONDecodeError):
            valid = False
            decoded = {}
        if not valid:
            raise ApiProblem(400, "CURSOR_INVALID", "cursor is invalid or belongs to another list")
        return str(decoded["id"])


class ApiWebSocketSession:
    def __init__(
        self,
        stream: ApiEventStream,
        cursors: _CursorCodec,
    ) -> None:
        self._stream = stream
        self._cursors = cursors

    def next_message(self, *, timeout: float = 0.0) -> Mapping[str, object]:
        batch = self._stream.next_batch(timeout=timeout)
        return {
            "events": [_event_json(event) for event in batch.events],
            "dropped_bulk_count": batch.dropped_bulk_count,
            "next_cursor": self._cursors.encode("events", str(batch.next_sequence)),
        }

    def close(self) -> None:
        self._stream.close()


class LocalApiApplication:
    """Pure request handler; the HTTP transport is intentionally separate."""

    def __init__(
        self,
        *,
        auth: BootstrapTokenAuthority,
        inventory: ProjectDeviceService,
        runs: RunStateService,
        evidence: EvidenceService | None = None,
        runtime: RepositoryApiRuntime | None = None,
        inventory_imports: InventoryImportService | None = None,
        nms_inventory: NmsInventoryService | None = None,
        nms_status: NmsStatusQueryService | None = None,
        nms_alarms: NmsAlarmQueryService | None = None,
        nms_timeline: NmsTimelineQueryService | None = None,
        control: ControlService | None = None,
        service_auth: ServiceClientAuthority | None = None,
        cursor_secret: bytes | None = None,
        clock_ns: Callable[[], int] = time.time_ns,
    ) -> None:
        if not isinstance(auth, BootstrapTokenAuthority):
            raise TypeError("auth must be BootstrapTokenAuthority")
        if not isinstance(inventory, ProjectDeviceService):
            raise TypeError("inventory must implement ProjectDeviceService")
        if not isinstance(runs, RunStateService):
            raise TypeError("runs must implement RunStateService")
        if evidence is not None and not isinstance(evidence, EvidenceService):
            raise TypeError("evidence must implement EvidenceService")
        if runtime is not None and not isinstance(runtime, RepositoryApiRuntime):
            raise TypeError("runtime must be RepositoryApiRuntime")
        if inventory_imports is not None and not isinstance(
            inventory_imports,
            InventoryImportService,
        ):
            raise TypeError("inventory_imports must be InventoryImportService")
        if nms_inventory is not None and not isinstance(nms_inventory, NmsInventoryService):
            raise TypeError("nms_inventory must implement NmsInventoryService")
        if nms_status is not None and not isinstance(nms_status, NmsStatusQueryService):
            raise TypeError("nms_status must implement NmsStatusQueryService")
        if nms_alarms is not None and not isinstance(nms_alarms, NmsAlarmQueryService):
            raise TypeError("nms_alarms must implement NmsAlarmQueryService")
        if nms_timeline is not None and not isinstance(nms_timeline, NmsTimelineQueryService):
            raise TypeError("nms_timeline must implement NmsTimelineQueryService")
        if control is not None and not isinstance(control, ControlService):
            raise TypeError("control must be ControlService")
        if service_auth is not None and not isinstance(service_auth, ServiceClientAuthority):
            raise TypeError("service_auth must be ServiceClientAuthority")
        if runtime is not None and cursor_secret is None:
            raise ValueError("cursor_secret is required with durable API runtime")
        self._auth = auth
        self._inventory = inventory
        self._runs = runs
        self._evidence = evidence
        self._runtime = runtime
        self._inventory_imports = inventory_imports
        self._nms_inventory = nms_inventory
        self._nms_status = nms_status
        self._nms_alarms = nms_alarms
        self._nms_timeline = nms_timeline
        self._control = control
        self._service_auth = service_auth
        self._cursors = _CursorCodec(cursor_secret)
        self._idempotency = _IdempotencyLedger(runtime)
        self._clock_ns = clock_ns
        self._audit: list[ApiAuditEntry] = []
        self._audit_lock = threading.Lock()
        self._request_lock = threading.RLock()

    @property
    def audit_entries(self) -> tuple[ApiAuditEntry, ...]:
        if self._runtime is not None:
            records = []
            cursor = None
            while True:
                page = self._runtime.list_audit(after_id=cursor, limit=200)
                records.extend(page)
                if len(page) < 200:
                    break
                cursor = page[-1].id
            return tuple(
                ApiAuditEntry(
                    request_id=record.request_id,
                    method=record.action,
                    path=record.target,
                    outcome=record.outcome,
                    status=record.status,
                    error_code=record.error_code,
                    at_ns=record.timestamp_ns,
                    id=record.id,
                    actor=record.actor,
                    prev_hash=record.prev_hash,
                    entry_hash=record.entry_hash,
                )
                for record in records
            )
        with self._audit_lock:
            return tuple(self._audit)

    def publish_event(
        self,
        *,
        event_class: str,
        kind: str,
        payload: Mapping[str, object],
    ) -> Mapping[str, object]:
        runtime = self._require_runtime()
        return _event_json(
            runtime.publish_event(
                event_class=event_class,
                kind=kind,
                payload=payload,
            )
        )

    def open_event_stream(
        self,
        *,
        target: str,
        headers: Mapping[str, str],
        peer_ip: str,
        peer_certificate: bytes | None = None,
    ) -> ApiWebSocketSession:
        normalized_headers = {key.lower(): value for key, value in headers.items()}
        parsed = urlsplit(target)
        self._authenticate(
            headers=normalized_headers,
            peer_ip=peer_ip,
            peer_certificate=peer_certificate,
            method="GET",
            path=parsed.path.rstrip("/") or "/",
        )
        if parsed.path.rstrip("/") != "/v1/events/stream":
            raise ApiProblem(404, "ROUTE_NOT_FOUND", "route does not exist")
        query = parse_qs(parsed.query, keep_blank_values=True)
        cursor = _single_query(query, "cursor")
        buffer_value = _single_query(query, "max_buffer")
        after_sequence = self._event_sequence(cursor)
        max_buffer = (
            50 if buffer_value is None else _integer_text(buffer_value, "max_buffer", minimum=1)
        )
        if max_buffer > 50:
            raise ApiProblem(
                400,
                "EVENT_BUFFER_INVALID",
                "max_buffer must be between 1 and 50",
            )
        return ApiWebSocketSession(
            self._require_runtime().open_stream(
                after_sequence=after_sequence,
                max_buffer=max_buffer,
            ),
            self._cursors,
        )

    def problem_response(self, problem: ApiProblem, *, request_id: str = "") -> ApiResponse:
        return self._problem_response(problem, request_id=request_id)

    def handle(
        self,
        *,
        method: str,
        target: str,
        headers: Mapping[str, str],
        body: bytes,
        peer_ip: str,
        peer_certificate: bytes | None = None,
    ) -> ApiResponse:
        normalized_headers = {key.lower(): value for key, value in headers.items()}
        request_id = normalized_headers.get("x-request-id", "")
        actor = ""
        parsed = urlsplit(target)
        path = parsed.path.rstrip("/") or "/"
        normalized_method = method.upper()
        try:
            actor = self._authenticate(
                headers=normalized_headers,
                peer_ip=peer_ip,
                peer_certificate=peer_certificate,
                method=normalized_method,
                path=path,
            )
        except AuthenticationError:
            return self._problem_response(
                ApiProblem(
                    401,
                    "AUTHENTICATION_FAILED",
                    "authentication failed",
                    category="authentication",
                ),
                request_id="",
            )
        is_mutation = normalized_method in _MUTATION_METHODS
        if is_mutation:
            try:
                request_id = _required_header(normalized_headers, "x-request-id")
            except ApiProblem as problem:
                return self._problem_response(problem, request_id="")

        try:
            with self._request_lock:
                if len(body) > _MAX_BODY_BYTES:
                    raise ApiProblem(413, "REQUEST_BODY_TOO_LARGE", "request body exceeds 1 MiB")
                response, replayed = self._dispatch(
                    method=normalized_method,
                    path=path,
                    query=parse_qs(parsed.query, keep_blank_values=True),
                    headers=normalized_headers,
                    body=body,
                )
        except ApiProblem as problem:
            response = self._problem_response(problem, request_id=request_id)
            replayed = False
        except (
            ControlServiceError,
            EvidenceServiceError,
            InventoryImportServiceError,
            NmsAlarmError,
            NmsInventoryError,
            NmsTimelineError,
            ProjectDeviceServiceError,
            RunStateServiceError,
        ) as error:
            problem = _service_problem(error)
            response = self._problem_response(problem, request_id=request_id)
            replayed = False
        except ApiRuntimeError as error:
            problem = ApiProblem(
                503,
                error.code,
                str(error),
                category="availability",
                retryable=True,
                causes=(
                    {
                        "category": "storage",
                        "code": error.cause_code or "API_RUNTIME_STORE_ERROR",
                    },
                ),
            )
            response = self._problem_response(problem, request_id=request_id)
            replayed = False
        except (TypeError, ValueError, KeyError, json.JSONDecodeError):
            problem = ApiProblem(400, "REQUEST_INVALID", "request payload is invalid")
            response = self._problem_response(problem, request_id=request_id)
            replayed = False
        except Exception:
            problem = ApiProblem(
                500,
                "INTERNAL_ERROR",
                "request could not be completed",
                category="internal",
                retryable=True,
            )
            response = self._problem_response(problem, request_id=request_id)
            replayed = False

        if is_mutation:
            error = response.body.get("error") if isinstance(response.body, Mapping) else None
            error_code = error.get("code") if isinstance(error, Mapping) else None
            entry = ApiAuditEntry(
                request_id=request_id,
                method=normalized_method,
                path=path,
                outcome=(
                    "REPLAYED" if replayed else ("SUCCEEDED" if response.status < 400 else "FAILED")
                ),
                status=response.status,
                error_code=str(error_code) if error_code is not None else None,
                at_ns=self._clock_ns(),
                actor=actor,
            )
            try:
                self._append_audit(entry)
            except ApiRuntimeError:
                if response.status < 500:
                    response = self._problem_response(
                        ApiProblem(
                            503,
                            "AUDIT_COMMIT_FAILED",
                            "mutation completed but its audit could not be committed",
                            category="availability",
                            retryable=True,
                        ),
                        request_id=request_id,
                    )
        return response

    def _authenticate(
        self,
        *,
        headers: Mapping[str, str],
        peer_ip: str,
        peer_certificate: bytes | None,
        method: str,
        path: str,
    ) -> str:
        if peer_certificate is not None:
            if self._service_auth is None:
                raise AuthenticationError("authentication failed")
            return self._service_auth.authenticate(
                certificate_der=peer_certificate,
                peer_ip=peer_ip,
                method=method,
                path=path,
            )
        self._auth.authenticate(
            authorization=headers.get("authorization"),
            process_id=headers.get("x-netverify-process-id"),
            peer_ip=peer_ip,
        )
        return f"interactive-process:{headers.get('x-netverify-process-id', '')}"

    def _dispatch(
        self,
        *,
        method: str,
        path: str,
        query: Mapping[str, list[str]],
        headers: Mapping[str, str],
        body: bytes,
    ) -> tuple[ApiResponse, bool]:
        if not path.startswith("/v1"):
            raise ApiProblem(404, "ROUTE_NOT_FOUND", "route does not exist")
        segments = [segment for segment in path.split("/") if segment]
        if segments == ["v1", "projects"] and method == "GET":
            return self._list_projects(query), False
        if segments == ["v1", "projects"] and method == "POST":
            return self._idempotent(method, path, headers, body, self._create_project)
        if segments == ["v1", "sessions"] and method == "GET":
            return self._list_sessions(query), False
        if segments == ["v1", "sessions"] and method == "POST":
            return self._idempotent(method, path, headers, body, self._create_session)
        if segments == ["v1", "listeners"] and method == "GET":
            return self._list_listeners(query), False
        if segments == ["v1", "listeners"] and method == "POST":
            return self._idempotent(method, path, headers, body, self._create_listener)
        if len(segments) == 3 and segments[:2] == ["v1", "projects"]:
            if method == "GET":
                return self._get_project(segments[2]), False
        if len(segments) == 4 and segments[:2] == ["v1", "projects"]:
            project_id, child = segments[2], segments[3]
            if child == "inventory" and method == "GET":
                return self._get_inventory(project_id, query), False
            if child == "status" and method == "GET":
                return self._get_nms_status(project_id), False
            if child == "alarms" and method == "GET":
                return self._get_nms_alarms(project_id, query), False
            if child == "timeline" and method == "GET":
                return self._get_nms_timeline(project_id, query), False
            if child == "inventory-imports:dry-run" and method == "POST":
                return self._idempotent(
                    method,
                    path,
                    headers,
                    body,
                    lambda payload: self._dry_run_inventory_import(project_id, payload),
                )
            if child == "inventory-imports:commit" and method == "POST":
                return self._idempotent(
                    method,
                    path,
                    headers,
                    body,
                    lambda payload: self._commit_inventory_import(project_id, headers, payload),
                )
            if child == "devices" and method == "GET":
                return self._list_devices(project_id, query), False
            if child == "devices" and method == "POST":
                return self._idempotent(
                    method,
                    path,
                    headers,
                    body,
                    lambda payload: self._create_device(project_id, payload),
                )
            if child == "runs" and method == "GET":
                return self._list_runs(project_id, query), False
            if child == "runs" and method == "POST":
                return self._idempotent(
                    method,
                    path,
                    headers,
                    body,
                    lambda payload: self._create_run(project_id, payload),
                )
        if len(segments) == 3 and segments[:2] == ["v1", "devices"]:
            if method == "GET":
                return self._get_device(segments[2]), False
            if method == "DELETE":
                return self._delete_device(segments[2]), False
        if len(segments) == 4 and segments[:2] == ["v1", "devices"]:
            device_id, child = segments[2], segments[3]
            if child == "endpoints" and method == "GET":
                return self._list_endpoints(device_id, query), False
            if child == "endpoints" and method == "POST":
                return self._idempotent(
                    method,
                    path,
                    headers,
                    body,
                    lambda payload: self._create_endpoint(device_id, payload),
                )
        if len(segments) == 3 and segments[:2] == ["v1", "endpoints"]:
            if method == "GET":
                return self._get_endpoint(segments[2]), False
        if len(segments) == 3 and segments[:2] == ["v1", "runs"]:
            run_action = segments[2].rpartition(":")
            if run_action[1] and method == "POST":
                run_id, action = run_action[0], run_action[2]
                if action in {"approve", "reject", "cancel"}:
                    return self._idempotent(
                        method,
                        path,
                        headers,
                        body,
                        lambda payload: self._run_action(
                            run_id,
                            action,
                            headers,
                            payload,
                        ),
                    )
            if method == "GET":
                return self._get_run(segments[2]), False
        if len(segments) == 3 and segments[:2] == ["v1", "sessions"]:
            if method == "GET":
                return self._get_session(segments[2]), False
            if method == "DELETE":
                return self._idempotent(
                    method,
                    path,
                    headers,
                    body,
                    lambda payload: self._close_session(segments[2], headers, payload),
                )
        if len(segments) == 3 and segments[:2] == ["v1", "listeners"]:
            listener_action = segments[2].rpartition(":")
            if listener_action[1] and method == "POST" and listener_action[2] in {"start", "stop"}:
                return self._idempotent(
                    method,
                    path,
                    headers,
                    body,
                    lambda payload: self._listener_action(
                        listener_action[0],
                        listener_action[2],
                        headers,
                        payload,
                    ),
                )
            if method == "GET":
                return self._get_listener(segments[2]), False
        if len(segments) == 4 and segments[:2] == ["v1", "runs"]:
            run_id, child = segments[2], segments[3]
            if child == "manifest" and method == "GET":
                return self._get_evidence_manifest(run_id), False
            if child == "evidence-verification" and method == "GET":
                return self._verify_evidence_manifest(run_id), False
            if child == "steps" and method == "GET":
                return self._list_steps(run_id, query), False
            if child == "steps" and method == "POST":
                return self._idempotent(
                    method,
                    path,
                    headers,
                    body,
                    lambda payload: self._create_step(run_id, payload),
                )
            if child == "transitions" and method == "POST":
                return self._idempotent(
                    method,
                    path,
                    headers,
                    body,
                    lambda payload: self._transition_run(run_id, headers, payload),
                )
        if len(segments) == 3 and segments[:2] == ["v1", "steps"]:
            if method == "GET":
                return self._get_step(segments[2]), False
        if len(segments) == 4 and segments[:2] == ["v1", "steps"]:
            step_id, child = segments[2], segments[3]
            if child == "transitions" and method == "POST":
                return self._idempotent(
                    method,
                    path,
                    headers,
                    body,
                    lambda payload: self._transition_step(step_id, headers, payload),
                )
        if segments == ["v1", "audit"] and method == "GET":
            return self._list_audit(query), False
        if segments == ["v1", "events"] and method == "GET":
            return self._list_events(query), False
        if segments == ["v1", "events", "stream"] and method == "GET":
            raise ApiProblem(
                426,
                "WEBSOCKET_UPGRADE_REQUIRED",
                "event stream requires a WebSocket upgrade",
            )
        raise ApiProblem(404, "ROUTE_NOT_FOUND", "route does not exist")

    def _idempotent(
        self,
        method: str,
        path: str,
        headers: Mapping[str, str],
        body: bytes,
        operation: Callable[[Mapping[str, Any]], ApiResponse],
    ) -> tuple[ApiResponse, bool]:
        key = _required_header(headers, "idempotency-key")
        if len(key.encode()) > 256:
            raise ApiProblem(400, "IDEMPOTENCY_KEY_INVALID", "idempotency key is too long")
        payload = _json_object(body)
        command_hash = hashlib.sha256(
            _canonical_json(
                {
                    "body": payload,
                    "if_match": headers.get("if-match"),
                    "method": method,
                    "path": path,
                }
            ).encode()
        ).hexdigest()
        request_id = headers.get("x-request-id", "")

        def guarded_operation() -> ApiResponse:
            try:
                return operation(payload)
            except ApiProblem as problem:
                return self._problem_response(problem, request_id=request_id)
            except (
                ControlServiceError,
                EvidenceServiceError,
                InventoryImportServiceError,
                ProjectDeviceServiceError,
                RunStateServiceError,
            ) as error:
                return self._problem_response(
                    _service_problem(error),
                    request_id=request_id,
                )
            except (TypeError, ValueError, KeyError, json.JSONDecodeError):
                return self._problem_response(
                    ApiProblem(400, "REQUEST_INVALID", "request payload is invalid"),
                    request_id=request_id,
                )
            except Exception:
                return self._problem_response(
                    ApiProblem(
                        500,
                        "INTERNAL_ERROR",
                        "request could not be completed",
                        category="internal",
                        retryable=True,
                    ),
                    request_id=request_id,
                )

        return self._idempotency.execute(
            key=key,
            command_hash=command_hash,
            operation=guarded_operation,
        )

    def _create_project(self, payload: Mapping[str, Any]) -> ApiResponse:
        project = self._inventory.create_project(
            CreateProject(
                name=_string(payload, "name"),
                owner=_string(payload, "owner"),
                timezone=_string(payload, "timezone"),
                tags=_string_tuple(payload.get("tags", []), "tags"),
                safety_policy=_object(payload.get("safety_policy", {}), "safety_policy"),
                retention=_object(payload.get("retention", {}), "retention"),
                schema_version=_integer(
                    payload.get("schema_version", 1),
                    "schema_version",
                    minimum=1,
                ),
            )
        )
        return ApiResponse(201, {"project": _project_json(project)})

    def _dry_run_inventory_import(
        self,
        project_id: str,
        payload: Mapping[str, Any],
    ) -> ApiResponse:
        preview = self._require_inventory_imports().dry_run(
            DryRunInventoryImport(
                project_id=project_id,
                source_format=_string(payload, "source_format"),
                content=_content_string(payload, "content"),
            )
        )
        return ApiResponse(
            200,
            {
                "inventory_import": _inventory_import_json(preview.record),
                "preview": {
                    "creates": preview.creates,
                    "operations": list(preview.operations),
                    "unchanged": preview.unchanged,
                    "updates": preview.updates,
                },
            },
            {"ETag": _etag(preview.record.base_project_version)},
        )

    def _commit_inventory_import(
        self,
        project_id: str,
        headers: Mapping[str, str],
        payload: Mapping[str, Any],
    ) -> ApiResponse:
        expected_version = _if_match(headers)
        body_version = _integer(
            payload.get("expected_project_version"),
            "expected_project_version",
            minimum=0,
        )
        if body_version != expected_version:
            raise ApiProblem(
                409,
                "VERSION_CONFLICT",
                "If-Match and expected_project_version do not match",
                category="conflict",
            )
        result = self._require_inventory_imports().commit(
            CommitInventoryImport(
                project_id=project_id,
                import_id=_string(payload, "import_id"),
                preview_hash=_string(payload, "preview_hash"),
                expected_project_version=expected_version,
            )
        )
        return ApiResponse(
            200,
            {
                "inventory_import": _inventory_import_json(result.record),
                "project": _project_json(result.project),
            },
            {"ETag": _etag(result.project.state_version)},
        )

    def _create_session(self, payload: Mapping[str, Any]) -> ApiResponse:
        session = self._require_control().open_session(
            OpenSession(
                project_id=_string(payload, "project_id"),
                device_id=_string(payload, "device_id"),
                protocol=_string(payload, "protocol"),
                run_id=_optional_string(payload.get("run_id"), "run_id"),
            )
        )
        return ApiResponse(
            201,
            {"session": _session_json(session)},
            {"ETag": _etag(session.state_version)},
        )

    def _create_listener(self, payload: Mapping[str, Any]) -> ApiResponse:
        listener = self._require_control().create_listener(
            CreateListener(
                owner_kind=_string(payload, "owner_kind"),
                owner_id=_string(payload, "owner_id"),
                protocol=_string(payload, "protocol"),
                bind_host=_string(payload, "bind_host"),
                port=_integer(payload.get("port"), "port", minimum=1, maximum=65535),
                transport=_string(payload, "transport"),
                lease_seconds=_integer(
                    payload.get("lease_seconds", 300),
                    "lease_seconds",
                    minimum=1,
                ),
            )
        )
        return ApiResponse(
            201,
            {"listener": _listener_json(listener)},
            {"ETag": _etag(listener.state_version)},
        )

    def _close_session(
        self,
        session_id: str,
        headers: Mapping[str, str],
        payload: Mapping[str, Any],
    ) -> ApiResponse:
        expected_version = _matching_version(headers, payload)
        session = self._require_control().close_session(
            session_id,
            expected_state_version=expected_version,
        )
        return ApiResponse(
            200,
            {"session": _session_json(session)},
            {"ETag": _etag(session.state_version)},
        )

    def _listener_action(
        self,
        listener_id: str,
        action: str,
        headers: Mapping[str, str],
        payload: Mapping[str, Any],
    ) -> ApiResponse:
        expected_version = _matching_version(headers, payload)
        control = self._require_control()
        if action == "start":
            listener = control.start_listener(
                listener_id,
                expected_state_version=expected_version,
            )
        else:
            listener = control.stop_listener(
                listener_id,
                expected_state_version=expected_version,
            )
        return ApiResponse(
            200,
            {"listener": _listener_json(listener)},
            {"ETag": _etag(listener.state_version)},
        )

    def _run_action(
        self,
        run_id: str,
        action: str,
        headers: Mapping[str, str],
        payload: Mapping[str, Any],
    ) -> ApiResponse:
        expected_version = _matching_version(headers, payload)
        control = self._require_control()
        if action == "cancel":
            result = control.cancel_run(
                CancelRun(
                    run_id=run_id,
                    expected_state_version=expected_version,
                    idempotency_key=_required_header(headers, "idempotency-key"),
                    reason_code=_optional_string(payload.get("reason_code"), "reason_code")
                    or "API_CANCEL_REQUESTED",
                )
            )
        else:
            command = DecideRun(
                run_id=run_id,
                expected_state_version=expected_version,
                binding_hash=_string(payload, "binding_hash"),
                policy_hash=_string(payload, "policy_hash"),
                expires_at_ns=_integer(
                    payload.get("expires_at_ns"),
                    "expires_at_ns",
                    minimum=1,
                ),
                approver=_string(payload, "approver"),
                idempotency_key=_required_header(headers, "idempotency-key"),
            )
            result = (
                control.approve_run(command) if action == "approve" else control.reject_run(command)
            )
        return ApiResponse(
            200,
            {"run": _run_json(result.run)},
            {"ETag": _etag(result.run.state_version)},
        )

    def _create_device(self, project_id: str, payload: Mapping[str, Any]) -> ApiResponse:
        device = self._inventory.register_device(
            RegisterDevice(
                project_id=project_id,
                name=_string(payload, "name"),
                mgmt_host=_string(payload, "mgmt_host"),
                resolved_ip=_optional_string(payload.get("resolved_ip"), "resolved_ip"),
                vendor=_optional_string(payload.get("vendor"), "vendor"),
                product=_optional_string(payload.get("product"), "product"),
                os=_optional_string(payload.get("os"), "os"),
                release=_optional_string(payload.get("release"), "release"),
                cli_mode=_optional_string(payload.get("cli_mode"), "cli_mode"),
                tags=_string_tuple(payload.get("tags", []), "tags"),
            )
        )
        return ApiResponse(201, {"device": _device_json(device)})

    def _create_endpoint(self, device_id: str, payload: Mapping[str, Any]) -> ApiResponse:
        endpoint = self._inventory.add_endpoint(
            AddEndpoint(
                device_id=device_id,
                protocol=_string(payload, "protocol"),
                role=_string(payload, "role"),
                host=_string(payload, "host"),
                port=_integer(payload.get("port"), "port", minimum=1, maximum=65535),
                transport=_string(payload, "transport"),
                address_family=_string(payload, "address_family"),
                timeout_ms=_integer(payload.get("timeout_ms"), "timeout_ms", minimum=1),
                scope_id=_optional_string(payload.get("scope_id"), "scope_id"),
                trust_policy=_object(payload.get("trust_policy", {}), "trust_policy"),
                credential_ref_id=_optional_string(
                    payload.get("credential_ref_id"),
                    "credential_ref_id",
                ),
            )
        )
        return ApiResponse(201, {"endpoint": _endpoint_json(endpoint)})

    def _create_run(self, project_id: str, payload: Mapping[str, Any]) -> ApiResponse:
        approval_binding_hash = _optional_string(
            payload.get("approval_binding_hash"),
            "approval_binding_hash",
        )
        approval_policy_hash = _optional_string(
            payload.get("approval_policy_hash"),
            "approval_policy_hash",
        )
        approval_expires_at_ns = (
            None
            if payload.get("approval_expires_at_ns") is None
            else _integer(
                payload.get("approval_expires_at_ns"),
                "approval_expires_at_ns",
                minimum=1,
            )
        )
        run = self._runs.create_run(
            CreateRun(
                project_id=project_id,
                scenario_version_id=_string(payload, "scenario_version_id"),
                seed=_integer(payload.get("seed"), "seed", minimum=0),
                approval_binding_hash=approval_binding_hash,
                approval_policy_hash=approval_policy_hash,
                approval_expires_at_ns=approval_expires_at_ns,
            )
        )
        return ApiResponse(201, {"run": _run_json(run)}, {"ETag": _etag(run.state_version)})

    def _create_step(self, run_id: str, payload: Mapping[str, Any]) -> ApiResponse:
        step = self._runs.create_step(
            CreateStepRun(
                run_id=run_id,
                step_key=_string(payload, "step_key"),
                action=_string(payload, "action"),
                parent_id=_optional_string(payload.get("parent_id"), "parent_id"),
            )
        )
        return ApiResponse(201, {"step": _step_json(step)}, {"ETag": _etag(step.state_version)})

    def _transition_run(
        self,
        run_id: str,
        headers: Mapping[str, str],
        payload: Mapping[str, Any],
    ) -> ApiResponse:
        expected_version = _if_match(headers)
        body_version = payload.get("expected_state_version")
        if (
            body_version is not None
            and _integer(body_version, "expected_state_version", minimum=0) != expected_version
        ):
            raise ApiProblem(
                409,
                "VERSION_CONFLICT",
                "If-Match and expected_state_version do not match",
                category="conflict",
            )
        result = self._runs.transition_run(
            TransitionRun(
                run_id=run_id,
                expected_state=_enum(RunState, payload, "expected_state"),
                expected_state_version=expected_version,
                next_state=_enum(RunState, payload, "next_state"),
                idempotency_key=_required_header(headers, "idempotency-key"),
                reason_code=_string(payload, "reason_code"),
                cleanup_status=_optional_string(payload.get("cleanup_status"), "cleanup_status"),
                residual_resources=_object_tuple(
                    payload.get("residual_resources", []),
                    "residual_resources",
                ),
                recovery_errors=_object_tuple(
                    payload.get("recovery_errors", []),
                    "recovery_errors",
                ),
            )
        )
        return ApiResponse(
            200,
            {"run": _run_json(result.run)},
            {"ETag": _etag(result.run.state_version)},
        )

    def _transition_step(
        self,
        step_id: str,
        headers: Mapping[str, str],
        payload: Mapping[str, Any],
    ) -> ApiResponse:
        expected_version = _if_match(headers)
        body_version = payload.get("expected_state_version")
        if (
            body_version is not None
            and _integer(body_version, "expected_state_version", minimum=0) != expected_version
        ):
            raise ApiProblem(
                409,
                "VERSION_CONFLICT",
                "If-Match and expected_state_version do not match",
                category="conflict",
            )
        result = self._runs.transition_step(
            TransitionStep(
                step_id=step_id,
                expected_state=_enum(StepState, payload, "expected_state"),
                expected_state_version=expected_version,
                next_state=_enum(StepState, payload, "next_state"),
                idempotency_key=_required_header(headers, "idempotency-key"),
                reason_code=_string(payload, "reason_code"),
                outcome_owner=_optional_string(payload.get("outcome_owner"), "outcome_owner"),
                timeout_owner=_optional_string(payload.get("timeout_owner"), "timeout_owner"),
                attempts=(
                    None
                    if payload.get("attempts") is None
                    else _integer(payload.get("attempts"), "attempts", minimum=0)
                ),
            )
        )
        return ApiResponse(
            200,
            {"step": _step_json(result.step)},
            {"ETag": _etag(result.step.state_version)},
        )

    def _get_project(self, project_id: str) -> ApiResponse:
        project = self._inventory.get_project(project_id)
        if project is None:
            raise ApiProblem(404, "PROJECT_NOT_FOUND", "project does not exist")
        return ApiResponse(200, {"project": _project_json(project)})

    def _get_device(self, device_id: str) -> ApiResponse:
        device = self._inventory.get_device(device_id)
        if device is None:
            raise ApiProblem(404, "DEVICE_NOT_FOUND", "device does not exist")
        return ApiResponse(200, {"device": _device_json(device)})

    def _delete_device(self, device_id: str) -> ApiResponse:
        device = self._inventory.delete_device(device_id)
        return ApiResponse(200, {"device": _device_json(device), "deleted": True})

    def _get_endpoint(self, endpoint_id: str) -> ApiResponse:
        endpoint = self._inventory.get_endpoint(endpoint_id)
        if endpoint is None:
            raise ApiProblem(404, "ENDPOINT_NOT_FOUND", "endpoint does not exist")
        return ApiResponse(200, {"endpoint": _endpoint_json(endpoint)})

    def _get_inventory(
        self,
        project_id: str,
        query: Mapping[str, list[str]],
    ) -> ApiResponse:
        if self._nms_inventory is not None:
            return self._get_nms_inventory(project_id, query)
        inventory = self._inventory.get_project_inventory(project_id)
        if inventory is None:
            raise ApiProblem(404, "PROJECT_NOT_FOUND", "project does not exist")
        return ApiResponse(
            200,
            {
                "project": _project_json(inventory.project),
                "devices": [
                    {
                        **_device_json(item.device),
                        "endpoints": [_endpoint_json(endpoint) for endpoint in item.endpoints],
                    }
                    for item in inventory.devices
                ],
            },
        )

    def _get_nms_inventory(
        self,
        project_id: str,
        query: Mapping[str, list[str]],
    ) -> ApiResponse:
        assert self._nms_inventory is not None
        scope = f"projects/{project_id}/nms-inventory"
        cursor_value = _single_query(query, "cursor")
        limit_value = _single_query(query, "limit")
        limit = 200 if limit_value is None else _integer_text(limit_value, "limit")
        if not 1 <= limit <= _MAX_PAGE_SIZE:
            raise ApiProblem(400, "PAGE_LIMIT_INVALID", "limit must be between 1 and 200")
        decoded_cursor = self._cursors.decode(scope, cursor_value)
        after_device_id: str | None = None
        expected_snapshot: str | None = None
        if decoded_cursor is not None:
            expected_snapshot, separator, after_device_id = decoded_cursor.partition(":")
            if separator != ":" or len(expected_snapshot) != 64 or not after_device_id:
                raise ApiProblem(400, "CURSOR_INVALID", "inventory cursor payload is invalid")
        page = self._nms_inventory.query(
            project_id,
            NmsInventoryQuery(
                search=_single_query(query, "search"),
                vendors=tuple(query.get("vendor", ())),
                protocols=tuple(query.get("protocol", ())),
                capability_ids=tuple(query.get("capability_id", ())),
                support_verdicts=tuple(query.get("support_verdict", ())),
                fields=tuple(
                    query.get(
                        "field",
                        ("device", "endpoints", "profiles", "capabilities"),
                    )
                ),
                requested_bulk_action_ids=tuple(query.get("bulk_action_id", ())),
                after_device_id=after_device_id,
                expected_source_snapshot_sha256=expected_snapshot,
                limit=limit,
            ),
        )
        if page is None:
            raise ApiProblem(404, "PROJECT_NOT_FOUND", "project does not exist")
        next_cursor = (
            None
            if page.next_after_device_id is None
            else self._cursors.encode(
                scope,
                f"{page.source_snapshot_sha256}:{page.next_after_device_id}",
            )
        )
        return ApiResponse(200, _nms_inventory_page_json(page, next_cursor))

    def _get_nms_status(self, project_id: str) -> ApiResponse:
        if self._nms_status is None:
            raise ApiProblem(
                404,
                "NMS_STATUS_API_NOT_CONFIGURED",
                "NMS status API is not configured",
                category="not_found",
            )
        result = self._nms_status.get_project_status(project_id)
        if result is None:
            raise ApiProblem(404, "NMS_STATUS_NOT_FOUND", "NMS status snapshot does not exist")
        return ApiResponse(200, {"status": _nms_status_json(result)})

    def _get_nms_alarms(
        self,
        project_id: str,
        query: Mapping[str, list[str]],
    ) -> ApiResponse:
        if self._nms_alarms is None:
            raise ApiProblem(
                404,
                "NMS_ALARM_API_NOT_CONFIGURED",
                "NMS alarm API is not configured",
                category="not_found",
            )
        scope = f"projects/{project_id}/nms-alarms"
        cursor_value = _single_query(query, "cursor")
        limit_value = _single_query(query, "limit")
        limit = 200 if limit_value is None else _integer_text(limit_value, "limit")
        if not 1 <= limit <= _MAX_PAGE_SIZE:
            raise ApiProblem(400, "PAGE_LIMIT_INVALID", "limit must be between 1 and 200")
        decoded_cursor = self._cursors.decode(scope, cursor_value)
        after_alarm_id: str | None = None
        expected_snapshot: str | None = None
        if decoded_cursor is not None:
            expected_snapshot, separator, after_alarm_id = decoded_cursor.partition(":")
            if separator != ":" or len(expected_snapshot) != 64 or not after_alarm_id:
                raise ApiProblem(400, "CURSOR_INVALID", "alarm cursor payload is invalid")
        stale_text = _single_query(query, "stale")
        if stale_text is None:
            stale = None
        elif stale_text in {"true", "false"}:
            stale = stale_text == "true"
        else:
            raise ApiProblem(400, "QUERY_INVALID", "stale must be true or false")
        page = self._nms_alarms.list_project_alarms(
            project_id,
            NmsAlarmQuery(
                device_ids=tuple(query.get("device_id", ())),
                source_kinds=tuple(
                    NmsAlarmSourceKind(value) for value in query.get("source_kind", ())
                ),
                states=tuple(NmsAlarmState(value) for value in query.get("state", ())),
                severities=tuple(NmsAlarmSeverity(value) for value in query.get("severity", ())),
                stale=stale,
                after_alarm_id=after_alarm_id,
                expected_snapshot_sha256=expected_snapshot,
                limit=limit,
            ),
        )
        next_cursor = (
            None
            if page.next_after_alarm_id is None
            else self._cursors.encode(
                scope,
                f"{page.source_snapshot_sha256}:{page.next_after_alarm_id}",
            )
        )
        return ApiResponse(200, _nms_alarm_page_json(page, next_cursor))

    def _get_nms_timeline(
        self,
        project_id: str,
        query: Mapping[str, list[str]],
    ) -> ApiResponse:
        if self._nms_timeline is None:
            raise ApiProblem(
                404,
                "NMS_TIMELINE_API_NOT_CONFIGURED",
                "NMS timeline API is not configured",
                category="not_found",
            )
        if self._inventory.get_project(project_id) is None:
            raise ApiProblem(404, "PROJECT_NOT_FOUND", "project does not exist")
        scope = f"projects/{project_id}/nms-timeline"
        cursor_value = _single_query(query, "cursor")
        limit_value = _single_query(query, "limit")
        limit = 200 if limit_value is None else _integer_text(limit_value, "limit")
        if not 1 <= limit <= _MAX_PAGE_SIZE:
            raise ApiProblem(400, "PAGE_LIMIT_INVALID", "limit must be between 1 and 200")
        decoded_cursor = self._cursors.decode(scope, cursor_value)
        after_event_id: str | None = None
        expected_snapshot: str | None = None
        if decoded_cursor is not None:
            expected_snapshot, separator, after_event_id = decoded_cursor.partition(":")
            if separator != ":" or len(expected_snapshot) != 64 or not after_event_id:
                raise ApiProblem(400, "CURSOR_INVALID", "timeline cursor payload is invalid")
        from_text = _single_query(query, "received_from_utc_ns")
        to_text = _single_query(query, "received_to_utc_ns")
        page = self._nms_timeline.list_project_timeline(
            project_id,
            NmsTimelineQuery(
                kinds=tuple(NmsTimelineKind(value) for value in query.get("kind", ())),
                device_ids=tuple(query.get("device_id", ())),
                collector_ids=tuple(query.get("collector_id", ())),
                run_ids=tuple(query.get("run_id", ())),
                received_from_utc_ns=(
                    None
                    if from_text is None
                    else _integer_text(from_text, "received_from_utc_ns", minimum=0)
                ),
                received_to_utc_ns=(
                    None
                    if to_text is None
                    else _integer_text(to_text, "received_to_utc_ns", minimum=0)
                ),
                after_timeline_event_id=after_event_id,
                expected_snapshot_sha256=expected_snapshot,
                limit=limit,
            ),
        )
        next_cursor = (
            None
            if page.next_after_timeline_event_id is None
            else self._cursors.encode(
                scope,
                f"{page.source_snapshot_sha256}:{page.next_after_timeline_event_id}",
            )
        )
        return ApiResponse(200, _nms_timeline_page_json(page, next_cursor))

    def _get_run(self, run_id: str) -> ApiResponse:
        run = self._runs.get_run(run_id)
        if run is None:
            raise ApiProblem(404, "RUN_NOT_FOUND", "run does not exist")
        return ApiResponse(200, {"run": _run_json(run)}, {"ETag": _etag(run.state_version)})

    def _get_step(self, step_id: str) -> ApiResponse:
        step = self._runs.get_step(step_id)
        if step is None:
            raise ApiProblem(404, "STEP_NOT_FOUND", "step does not exist")
        return ApiResponse(200, {"step": _step_json(step)}, {"ETag": _etag(step.state_version)})

    def _get_session(self, session_id: str) -> ApiResponse:
        session = self._require_control().get_session(session_id)
        if session is None:
            raise ApiProblem(404, "SESSION_NOT_FOUND", "session does not exist")
        return ApiResponse(
            200,
            {"session": _session_json(session)},
            {"ETag": _etag(session.state_version)},
        )

    def _get_listener(self, listener_id: str) -> ApiResponse:
        listener = self._require_control().get_listener(listener_id)
        if listener is None:
            raise ApiProblem(404, "LISTENER_NOT_FOUND", "listener does not exist")
        return ApiResponse(
            200,
            {"listener": _listener_json(listener)},
            {"ETag": _etag(listener.state_version)},
        )

    def _get_evidence_manifest(self, run_id: str) -> ApiResponse:
        evidence = self._require_evidence()
        manifest = evidence.get_manifest(run_id)
        if manifest is None:
            raise ApiProblem(
                404,
                "EVIDENCE_MANIFEST_NOT_FOUND",
                "Run evidence manifest does not exist",
                category="not_found",
            )
        return ApiResponse(200, {"manifest": _manifest_json(manifest)})

    def _verify_evidence_manifest(self, run_id: str) -> ApiResponse:
        verification = self._require_evidence().verify_manifest(run_id)
        return ApiResponse(
            200,
            {
                "manifest": _manifest_json(verification.manifest),
                "verification": {
                    "issues": list(verification.issues),
                    "valid": verification.valid,
                },
            },
        )

    def _require_evidence(self) -> EvidenceService:
        if self._evidence is None:
            raise ApiProblem(
                404,
                "EVIDENCE_API_NOT_CONFIGURED",
                "evidence API is not configured",
                category="not_found",
            )
        return self._evidence

    def _list_projects(self, query: Mapping[str, list[str]]) -> ApiResponse:
        scope = "projects"
        after_id, limit = self._page(scope, query)
        records = self._inventory.list_projects(after_id=after_id, limit=limit)
        return self._page_response(scope, records, _project_json, limit)

    def _list_devices(self, project_id: str, query: Mapping[str, list[str]]) -> ApiResponse:
        scope = f"projects/{project_id}/devices"
        after_id, limit = self._page(scope, query)
        records = self._inventory.list_devices(project_id, after_id=after_id, limit=limit)
        return self._page_response(scope, records, _device_json, limit)

    def _list_endpoints(self, device_id: str, query: Mapping[str, list[str]]) -> ApiResponse:
        scope = f"devices/{device_id}/endpoints"
        after_id, limit = self._page(scope, query)
        records = self._inventory.list_endpoints(device_id, after_id=after_id, limit=limit)
        return self._page_response(scope, records, _endpoint_json, limit)

    def _list_runs(self, project_id: str, query: Mapping[str, list[str]]) -> ApiResponse:
        scope = f"projects/{project_id}/runs"
        after_id, limit = self._page(scope, query)
        records = self._runs.list_runs(project_id, after_id=after_id, limit=limit)
        return self._page_response(scope, records, _run_json, limit)

    def _list_steps(self, run_id: str, query: Mapping[str, list[str]]) -> ApiResponse:
        scope = f"runs/{run_id}/steps"
        after_id, limit = self._page(scope, query)
        records = self._runs.list_steps(run_id, after_id=after_id, limit=limit)
        return self._page_response(scope, records, _step_json, limit)

    def _list_sessions(self, query: Mapping[str, list[str]]) -> ApiResponse:
        scope = "sessions"
        after_id, limit = self._page(scope, query)
        records = self._require_control().list_sessions(after_id=after_id, limit=limit)
        return self._page_response(scope, records, _session_json, limit)

    def _list_listeners(self, query: Mapping[str, list[str]]) -> ApiResponse:
        scope = "listeners"
        after_id, limit = self._page(scope, query)
        records = self._require_control().list_listeners(after_id=after_id, limit=limit)
        return self._page_response(scope, records, _listener_json, limit)

    def _list_audit(self, query: Mapping[str, list[str]]) -> ApiResponse:
        scope = "audit"
        after_id, limit = self._page(scope, query)
        records = self._require_runtime().list_audit(after_id=after_id, limit=limit)
        return self._page_response(scope, records, _audit_json, limit)

    def _list_events(self, query: Mapping[str, list[str]]) -> ApiResponse:
        cursor = _single_query(query, "cursor")
        limit_value = _single_query(query, "limit")
        limit = 200 if limit_value is None else _integer_text(limit_value, "limit")
        if limit < 1 or limit > _MAX_PAGE_SIZE:
            raise ApiProblem(400, "PAGE_LIMIT_INVALID", "limit must be between 1 and 200")
        classes = query.get("event_class")
        event_classes = None if classes is None else tuple(classes)
        if event_classes is not None and (
            not event_classes
            or any(
                value not in {"control", "error", "assertion", "bulk"} for value in event_classes
            )
        ):
            raise ApiProblem(
                400,
                "EVENT_CLASS_INVALID",
                "event_class must be control, error, assertion, or bulk",
            )
        events = self._require_runtime().query_events(
            after_sequence=self._event_sequence(cursor),
            event_classes=event_classes,
            limit=limit,
        )
        next_cursor = None
        if len(events) == limit and events:
            next_cursor = self._cursors.encode("events", str(events[-1].sequence))
        return ApiResponse(
            200,
            {
                "items": [_event_json(event) for event in events],
                "next_cursor": next_cursor,
            },
        )

    def _event_sequence(self, cursor: str | None) -> int:
        decoded = self._cursors.decode("events", cursor)
        if decoded is None:
            return 0
        return _integer_text(decoded, "event cursor", minimum=0)

    def _require_runtime(self) -> RepositoryApiRuntime:
        if self._runtime is None:
            raise ApiProblem(
                404,
                "API_RUNTIME_NOT_CONFIGURED",
                "durable API runtime is not configured",
                category="not_found",
            )
        return self._runtime

    def _require_inventory_imports(self) -> InventoryImportService:
        if self._inventory_imports is None:
            raise ApiProblem(
                404,
                "INVENTORY_IMPORT_API_NOT_CONFIGURED",
                "inventory import API is not configured",
                category="not_found",
            )
        return self._inventory_imports

    def _require_control(self) -> ControlService:
        if self._control is None:
            raise ApiProblem(
                404,
                "CONTROL_API_NOT_CONFIGURED",
                "control API is not configured",
                category="not_found",
            )
        return self._control

    def _page(
        self,
        scope: str,
        query: Mapping[str, list[str]],
    ) -> tuple[str | None, int]:
        cursor_value = _single_query(query, "cursor")
        limit_value = _single_query(query, "limit")
        limit = 200 if limit_value is None else _integer_text(limit_value, "limit")
        if limit < 1 or limit > _MAX_PAGE_SIZE:
            raise ApiProblem(400, "PAGE_LIMIT_INVALID", "limit must be between 1 and 200")
        return self._cursors.decode(scope, cursor_value), limit

    def _page_response[RecordT](
        self,
        scope: str,
        records: Sequence[RecordT],
        serializer: Callable[[RecordT], Mapping[str, object]],
        limit: int,
    ) -> ApiResponse:
        next_cursor = None
        if len(records) == limit and records:
            final_item = serializer(records[-1])
            next_cursor = self._cursors.encode(scope, str(final_item["id"]))
        return ApiResponse(
            200,
            {
                "items": [serializer(record) for record in records],
                "next_cursor": next_cursor,
            },
        )

    def _problem_response(self, problem: ApiProblem, *, request_id: str) -> ApiResponse:
        causes: list[Mapping[str, str]] = [dict(cause) for cause in problem.causes]
        body: dict[str, object] = {
            "error": {
                "category": problem.category,
                "code": problem.code,
                "message": str(problem),
                "retryable": problem.retryable,
                "context": {},
                "suggestions": list(problem.suggestions),
                "causes": causes,
            }
        }
        if request_id:
            body["request_id"] = request_id
        return ApiResponse(problem.status, body)

    def _append_audit(self, entry: ApiAuditEntry) -> None:
        if self._runtime is not None:
            record = self._runtime.append_audit(
                request_id=entry.request_id,
                actor=entry.actor or "interactive-process:unknown",
                action=entry.method,
                target=entry.path,
                outcome=entry.outcome,
                status=entry.status,
                error_code=entry.error_code,
                details_redacted={
                    "method": entry.method,
                    "path": entry.path,
                    "status": entry.status,
                },
            )
            self._runtime.publish_event(
                event_class="error" if entry.status >= 400 else "control",
                kind="api.audit",
                payload={
                    "audit_id": record.id,
                    "error_code": record.error_code,
                    "outcome": record.outcome,
                    "request_id": record.request_id,
                    "status": record.status,
                },
            )
            return
        with self._audit_lock:
            self._audit.append(entry)


def _service_problem(
    error: (
        ControlServiceError
        | EvidenceServiceError
        | InventoryImportServiceError
        | NmsAlarmError
        | NmsInventoryError
        | NmsTimelineError
        | ProjectDeviceServiceError
        | RunStateServiceError
    ),
) -> ApiProblem:
    code = error.code
    if code.endswith("_NOT_FOUND"):
        status = 404
        category = "not_found"
    elif code in {
        "VERSION_CONFLICT",
        "INVALID_STATE_TRANSITION",
        "IDEMPOTENCY_KEY_REUSED",
        "INVENTORY_CONFLICT",
        "DEVICE_IN_USE",
        "NMS_INVENTORY_SNAPSHOT_CHANGED",
        "NMS_ALARM_SNAPSHOT_CHANGED",
        "NMS_TIMELINE_SNAPSHOT_CHANGED",
        "STATE_CONFLICT",
        "RUN_TERMINAL",
    }:
        status = 409
        category = "conflict"
    elif (
        code.endswith("_UNAVAILABLE")
        or code.endswith("_FAILED")
        or code == "STATE_STORE_UNAVAILABLE"
    ):
        status = 503
        category = "availability"
    elif code == "INVENTORY_PREVIEW_CORRUPT":
        status = 500
        category = "internal"
    else:
        status = 400
        category = "request"
    causes: list[Mapping[str, str]] = [{"category": "engine", "code": code}]
    cause_code = getattr(error, "cause_code", None)
    if cause_code:
        causes.append({"category": "storage", "code": cause_code})
    return ApiProblem(
        status,
        code,
        str(error),
        category=category,
        retryable=status == 503,
        causes=causes,
    )


def _required_header(headers: Mapping[str, str], name: str) -> str:
    value = headers.get(name)
    if not isinstance(value, str) or not value or value != value.strip():
        code = "IDEMPOTENCY_KEY_REQUIRED" if name == "idempotency-key" else "REQUEST_ID_REQUIRED"
        raise ApiProblem(400, code, f"{name} header is required")
    return value


def _if_match(headers: Mapping[str, str]) -> int:
    value = headers.get("if-match")
    if value is None:
        raise ApiProblem(428, "IF_MATCH_REQUIRED", "If-Match state version is required")
    normalized = value.strip()
    if normalized.startswith('W/"') and normalized.endswith('"'):
        normalized = normalized[3:-1]
    elif normalized.startswith('"') and normalized.endswith('"'):
        normalized = normalized[1:-1]
    return _integer_text(normalized, "If-Match", minimum=0)


def _etag(version: int) -> str:
    return f'"{version}"'


def _matching_version(headers: Mapping[str, str], payload: Mapping[str, Any]) -> int:
    expected_version = _if_match(headers)
    body_version = payload.get("expected_state_version")
    if (
        body_version is not None
        and _integer(body_version, "expected_state_version", minimum=0) != expected_version
    ):
        raise ApiProblem(
            409,
            "VERSION_CONFLICT",
            "If-Match and expected_state_version do not match",
            category="conflict",
        )
    return expected_version


def _json_object(body: bytes) -> Mapping[str, Any]:
    try:
        decoded = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as cause:
        raise ApiProblem(400, "JSON_INVALID", "request body must be valid UTF-8 JSON") from cause
    return _object(decoded, "request body")


def _object(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, dict) or not all(isinstance(key, str) for key in value):
        raise ApiProblem(400, "FIELD_INVALID", f"{label} must be a JSON object")
    return value


def _string(payload: Mapping[str, Any], key: str) -> str:
    value = payload.get(key)
    if not isinstance(value, str) or not value or value != value.strip():
        raise ApiProblem(400, "FIELD_INVALID", f"{key} must be a non-empty trimmed string")
    return value


def _content_string(payload: Mapping[str, Any], key: str) -> str:
    value = payload.get(key)
    if not isinstance(value, str) or not value:
        raise ApiProblem(400, "FIELD_INVALID", f"{key} must be a non-empty string")
    return value


def _optional_string(value: object, label: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value or value != value.strip():
        raise ApiProblem(400, "FIELD_INVALID", f"{label} must be null or a trimmed string")
    return value


def _string_tuple(value: object, label: str) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise ApiProblem(400, "FIELD_INVALID", f"{label} must be an array of strings")
    result = tuple(value)
    if any(not isinstance(item, str) or not item or item != item.strip() for item in result):
        raise ApiProblem(400, "FIELD_INVALID", f"{label} must be an array of strings")
    return result


def _object_tuple(value: object, label: str) -> tuple[object, ...]:
    if not isinstance(value, list):
        raise ApiProblem(400, "FIELD_INVALID", f"{label} must be an array")
    return tuple(value)


def _integer(
    value: object,
    label: str,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ApiProblem(400, "FIELD_INVALID", f"{label} must be an integer")
    if minimum is not None and value < minimum:
        raise ApiProblem(400, "FIELD_INVALID", f"{label} is below its minimum")
    if maximum is not None and value > maximum:
        raise ApiProblem(400, "FIELD_INVALID", f"{label} exceeds its maximum")
    return value


def _integer_text(value: str, label: str, *, minimum: int | None = None) -> int:
    try:
        parsed = int(value)
    except ValueError as cause:
        raise ApiProblem(400, "FIELD_INVALID", f"{label} must be an integer") from cause
    return _integer(parsed, label, minimum=minimum)


def _enum[EnumT](enum_type: type[EnumT], payload: Mapping[str, Any], key: str) -> EnumT:
    value = _string(payload, key)
    try:
        return enum_type(value)
    except ValueError as cause:
        raise ApiProblem(400, "FIELD_INVALID", f"{key} is not a supported value") from cause


def _single_query(query: Mapping[str, list[str]], key: str) -> str | None:
    values = query.get(key)
    if values is None:
        return None
    if len(values) != 1 or not values[0]:
        raise ApiProblem(400, "QUERY_INVALID", f"{key} must occur exactly once")
    return values[0]


def _canonical_json(value: object) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    )


def _project_json(record: ProjectRecord) -> Mapping[str, object]:
    return {
        "id": record.id,
        "name": record.name,
        "owner": record.owner,
        "timezone": record.timezone,
        "tags": json.loads(record.tags_json),
        "safety_policy": json.loads(record.safety_policy_json),
        "retention": json.loads(record.retention_json),
        "schema_version": record.schema_version,
        "state_version": record.state_version,
    }


def _device_json(record: DeviceRecord) -> Mapping[str, object]:
    return {
        "id": record.id,
        "project_id": record.project_id,
        "name": record.name,
        "mgmt_host": record.mgmt_host,
        "resolved_ip": record.resolved_ip,
        "vendor": record.vendor,
        "product": record.product,
        "os": record.os,
        "release": record.release,
        "cli_mode": record.cli_mode,
        "tags": json.loads(record.tags_json),
    }


def _endpoint_json(record: EndpointRecord) -> Mapping[str, object]:
    return {
        "id": record.id,
        "device_id": record.device_id,
        "protocol": record.protocol,
        "role": record.role,
        "host": record.host,
        "port": record.port,
        "transport": record.transport,
        "address_family": record.address_family,
        "timeout_ms": record.timeout_ms,
        "scope_id": record.scope_id,
        "trust_policy": json.loads(record.trust_policy_json),
        "credential_ref_id": record.credential_ref_id,
    }


def _nms_inventory_page_json(
    page: NmsInventoryPage,
    next_cursor: str | None,
) -> Mapping[str, object]:
    fields = frozenset(page.fields)
    result: dict[str, object] = {
        "project": _project_json(page.project),
        "items": [_nms_device_json(item, fields) for item in page.devices],
        "bulk_action_ids": list(page.bulk_action_ids),
        "fields": list(page.fields),
        "source_snapshot_sha256": page.source_snapshot_sha256,
        "source_manifest_sha256": page.source_manifest_sha256,
        "total_matched_devices": page.total_matched_devices,
        "next_cursor": next_cursor,
    }
    if "capabilities" in fields:
        result["capability_profiles"] = [
            _nms_capability_json(profile) for profile in page.capability_profiles
        ]
    return result


def _nms_device_json(
    snapshot: NmsDeviceSnapshot,
    fields: frozenset[str],
) -> Mapping[str, object]:
    result: dict[str, object] = {"id": snapshot.id}
    if "device" in fields:
        assert snapshot.device is not None
        result["device"] = _device_json(snapshot.device)
    if "endpoints" in fields:
        result["endpoints"] = [_endpoint_json(endpoint) for endpoint in snapshot.endpoints]
    if "profiles" in fields:
        result["profiles"] = [_nms_endpoint_profile_json(profile) for profile in snapshot.profiles]
    return result


def _nms_endpoint_profile_json(
    profile: NmsEndpointProfileSnapshot,
) -> Mapping[str, object]:
    return {
        "profile_id": profile.profile_id,
        "endpoint_id": profile.endpoint_id,
        "protocol": profile.protocol,
        "role": profile.role,
        "transport": profile.transport,
        "address_family": profile.address_family,
        "timeout_ms": profile.timeout_ms,
        "scope_id": profile.scope_id,
        "trust_policy_sha256": profile.trust_policy_sha256,
        "credential_reference_present": profile.credential_reference_present,
    }


def _nms_capability_json(
    profile: NmsCapabilityProfileSnapshot,
) -> Mapping[str, object]:
    return {
        "capability_id": profile.capability_id,
        "action_profile_id": profile.action_profile_id,
        "role": profile.role,
        "target_release": profile.target_release,
        "support_verdict": profile.support_verdict,
        "profile_sha256": profile.profile_sha256,
    }


def _nms_status_json(result: NmsStatusResult) -> Mapping[str, object]:
    return {
        "project_id": result.project_id,
        "run_id": result.run_id,
        "lease_id": result.lease_id,
        "plan_sha256": result.plan_sha256,
        "result_sha256": result.result_sha256,
        "stop_reason": result.stop_reason,
        "poll_cycles": result.poll_cycles,
        "started_at_ns": result.started_at_ns,
        "completed_at_ns": result.completed_at_ns,
        "views": [
            {
                "device_id": item.device_id,
                "kpi_id": item.kpi_id,
                "profile_sha256": item.profile_sha256,
                "state": item.state.value,
                "stale_reason": item.stale_reason,
                "source_id": item.source_id,
                "series_id": item.series_id,
                "normalized_value": item.normalized_value,
                "output_unit": item.output_unit,
                "last_observed_at_ns": item.last_observed_at_ns,
            }
            for item in result.views
        ],
        "series": [
            {
                "series_id": item.series_id,
                "device_id": item.device_id,
                "kpi_id": item.kpi_id,
                "source_id": item.source_id,
                "source_kind": item.source_kind,
                "profile_sha256": item.profile_sha256,
                "normalization_rule_sha256": item.normalization_rule_sha256,
                "generation": item.generation,
                "started_at_ns": item.started_at_ns,
                "continuous_from_series_id": item.continuous_from_series_id,
            }
            for item in result.series
        ],
        "samples": [
            {
                "series_id": item.series_id,
                "device_id": item.device_id,
                "kpi_id": item.kpi_id,
                "source_id": item.source_id,
                "normalized_value": item.normalized_value,
                "output_unit": item.output_unit,
                "observed_at_ns": item.observed_at_ns,
                "received_at_ns": item.received_at_ns,
                "source_sample_id_sha256": item.source_sample_id_sha256,
                "raw_value_sha256": item.raw_value_sha256,
            }
            for item in result.samples
        ],
        "attempts": [
            {
                "device_id": item.device_id,
                "kpi_id": item.kpi_id,
                "source_id": item.source_id,
                "cycle_index": item.cycle_index,
                "status": item.status.value,
                "reason_code": item.reason_code,
                "mapping_id": item.mapping_id,
                "started_at_ns": item.started_at_ns,
                "completed_at_ns": item.completed_at_ns,
                "absolute_budget_deadline_ns": item.absolute_budget_deadline_ns,
            }
            for item in result.attempts
        ],
        "audits": [
            {
                "event_id": item.event_id,
                "event_type": item.event_type,
                "project_id": item.project_id,
                "run_id": item.run_id,
                "lease_id": item.lease_id,
                "device_id": item.device_id,
                "kpi_id": item.kpi_id,
                "previous_source_id": item.previous_source_id,
                "source_id": item.source_id,
                "previous_series_id": item.previous_series_id,
                "series_id": item.series_id,
                "mapping_id": item.mapping_id,
                "reason_code": item.reason_code,
                "at_ns": item.at_ns,
            }
            for item in result.audits
        ],
    }


def _nms_alarm_page_json(
    page: NmsAlarmPage,
    next_cursor: str | None,
) -> Mapping[str, object]:
    return {
        "items": [
            {
                "alarm_id": item.alarm_id,
                "project_id": item.project_id,
                "device_id": item.device_id,
                "source_kind": item.source_kind.value,
                "source_instance_id": item.source_instance_id,
                "alarm_code": item.alarm_code,
                "object_key": item.object_key,
                "profile_sha256": item.profile_sha256,
                "rule_id": item.rule_id,
                "state": item.state.value,
                "severity": item.severity.value,
                "stale": item.stale,
                "count": item.count,
                "first_received_at_ns": item.first_received_at_ns,
                "last_received_at_ns": item.last_received_at_ns,
                "state_version": item.state_version,
                "dedup_key_sha256": item.dedup_key_sha256,
                "raw_links": [
                    {
                        "source_event_id": link.source_event_id,
                        "raw_event_sha256": link.raw_event_sha256,
                        "source_time_ns": link.source_time_ns,
                        "received_at_ns": link.received_at_ns,
                    }
                    for link in item.raw_links
                ],
                "transitions": [
                    {
                        "state_version": transition.state_version,
                        "state": transition.state.value,
                        "severity": transition.severity.value,
                        "stale": transition.stale,
                        "reason": transition.reason,
                        "source_event_id": transition.source_event_id,
                        "at_ns": transition.at_ns,
                    }
                    for transition in item.transitions
                ],
            }
            for item in page.alarms
        ],
        "source_snapshot_sha256": page.source_snapshot_sha256,
        "total_matched_alarms": page.total_matched_alarms,
        "next_cursor": next_cursor,
    }


def _nms_timeline_page_json(
    page: NmsTimelinePage,
    next_cursor: str | None,
) -> Mapping[str, object]:
    return {
        "items": [
            {
                "timeline_event_id": item.event.timeline_event_id,
                "source_event_id": item.event.source_event_id,
                "project_id": item.event.project_id,
                "kind": item.event.kind.value,
                "event_code": item.event.event_code,
                "device_id": item.event.device_id,
                "collector_id": item.event.collector_id,
                "run_id": item.event.run_id,
                "stable_sequence": item.stable_sequence,
                "scope_sequence": item.scope_sequence,
                "order_from_previous": item.order_from_previous.value,
                "order_uncertain": item.order_uncertain,
                "clock": {
                    "host_id": item.event.clock.host_id,
                    "engine_instance_id": item.event.clock.engine_instance_id,
                    "monotonic_epoch_id": item.event.clock.monotonic_epoch_id,
                    "receive_monotonic_ns": item.event.clock.receive_monotonic_ns,
                    "received_at_utc_ns": item.event.clock.received_at_utc_ns,
                    "clock_uncertainty_ns": item.event.clock.clock_uncertainty_ns,
                    "earliest_utc_ns": item.event.clock.earliest_utc_ns,
                    "latest_utc_ns": item.event.clock.latest_utc_ns,
                    "wall_clock_source": item.event.clock.wall_clock_source,
                    "monotonic_source": item.event.clock.monotonic_source,
                    "source_wall_time_ns": item.event.clock.source_wall_time_ns,
                },
                "links": [
                    {
                        "kind": link.kind.value,
                        "target_id": link.target_id,
                        "target_sha256": link.target_sha256,
                    }
                    for link in item.event.links
                ],
            }
            for item in page.items
        ],
        "source_snapshot_sha256": page.source_snapshot_sha256,
        "total_matched_events": page.total_matched_events,
        "next_cursor": next_cursor,
    }


def _run_json(record: RunRecord) -> Mapping[str, object]:
    result: dict[str, object] = {
        "id": record.id,
        "project_id": record.project_id,
        "scenario_version_id": record.scenario_version_id,
        "state": record.state,
        "state_version": record.state_version,
        "seed": record.seed,
        "terminal_reason_code": record.terminal_reason_code,
        "started_at_ns": record.started_at_ns,
        "ended_at_ns": record.ended_at_ns,
        "cleanup_status": record.cleanup_status,
        "residual_resources": json.loads(record.residual_resources_json),
        "recovery_errors": json.loads(record.recovery_errors_json),
    }
    if record.approval_binding_hash is not None:
        result["approval_binding_hash"] = record.approval_binding_hash
        result["approval_policy_hash"] = record.approval_policy_hash
        result["approval_expires_at_ns"] = record.approval_expires_at_ns
    return result


def _inventory_import_json(record: InventoryImportRecord) -> Mapping[str, object]:
    return {
        "id": record.id,
        "project_id": record.project_id,
        "source_format": record.source_format,
        "input_sha256": record.input_sha256,
        "preview_hash": record.preview_hash,
        "base_project_version": record.base_project_version,
        "status": record.status,
        "created_at_ns": record.created_at_ns,
        "committed_at_ns": record.committed_at_ns,
    }


def _session_json(record: SessionRecord) -> Mapping[str, object]:
    return {
        "id": record.id,
        "project_id": record.project_id,
        "run_id": record.run_id,
        "device_id": record.device_id,
        "protocol": record.protocol,
        "transport_session_id": record.transport_session_id,
        "worker_generation": record.worker_generation,
        "state": record.state,
        "state_version": record.state_version,
        "created_at_ns": record.created_at_ns,
        "updated_at_ns": record.updated_at_ns,
    }


def _listener_json(record: ListenerRecord) -> Mapping[str, object]:
    return {
        "id": record.id,
        "owner_kind": record.owner_kind,
        "owner_run_id": record.owner_run_id,
        "owner_manual_session_id": record.owner_manual_session_id,
        "protocol": record.protocol,
        "bind_host": record.bind_host,
        "port": record.port,
        "transport": record.transport,
        "lease_id": record.lease_id,
        "lease_expires_at_ns": record.lease_expires_at_ns,
        "worker_id": record.worker_id,
        "worker_generation": record.worker_generation,
        "readiness": json.loads(record.readiness_json),
        "state": record.state,
        "state_version": record.state_version,
        "created_at_ns": record.created_at_ns,
        "updated_at_ns": record.updated_at_ns,
    }


def _step_json(record: StepRunRecord) -> Mapping[str, object]:
    return {
        "id": record.id,
        "run_id": record.run_id,
        "parent_id": record.parent_id,
        "step_key": record.step_key,
        "action": record.action,
        "state": record.state,
        "state_version": record.state_version,
        "reason_code": record.reason_code,
        "outcome_owner": record.outcome_owner,
        "timeout_owner": record.timeout_owner,
        "attempts": record.attempts,
    }


def _audit_json(record: ApiAuditRecord) -> Mapping[str, object]:
    return {
        "id": record.id,
        "request_id": record.request_id,
        "actor": record.actor,
        "action": record.action,
        "target": record.target,
        "outcome": record.outcome,
        "status": record.status,
        "error_code": record.error_code,
        "details_redacted": json.loads(record.details_redacted_json),
        "timestamp_ns": record.timestamp_ns,
        "prev_hash": record.prev_hash,
        "entry_hash": record.entry_hash,
    }


def _event_json(event: ApiEvent) -> Mapping[str, object]:
    return {
        "id": event.id,
        "sequence": event.sequence,
        "event_class": event.event_class,
        "kind": event.kind,
        "payload": dict(event.payload),
        "created_at_ns": event.created_at_ns,
    }


def _manifest_json(record: EvidenceManifestRecord) -> Mapping[str, object]:
    return {
        "committed_at_ns": record.committed_at_ns,
        "generation": record.generation,
        "id": record.id,
        "manifest": json.loads(record.manifest_json),
        "manifest_sha256": record.manifest_sha256,
        "run_id": record.run_id,
        "schema_version": record.schema_version,
    }
