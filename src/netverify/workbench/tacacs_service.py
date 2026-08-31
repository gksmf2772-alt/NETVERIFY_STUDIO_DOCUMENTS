"""Product-facing loopback TACACS+ AAA server and deterministic generator workflows."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import os
import socket
import threading
import time
from collections.abc import Coroutine
from concurrent.futures import Future
from dataclasses import asdict, dataclass
from enum import Enum
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from netverify.engine import ProjectDeviceService
from netverify.security import (
    CredentialKind,
    EvidenceProtectionService,
    InteractiveCredentialVault,
    SecretAccessGrant,
    SecretAccessPurpose,
    SecretValue,
    VaultAccessPurpose,
)
from netverify.storage import new_uuid7
from netverify.tacacs import (
    TacacsAccountingRequest,
    TacacsAuthenticationRequest,
    TacacsAuthorizationRequest,
    TacacsAuthorizationRule,
    TacacsClientBinding,
    TacacsFaultProfile,
    TacacsGenerator,
    TacacsGeneratorConfig,
    TacacsGeneratorPlan,
    TacacsPolicySet,
    TacacsServer,
    TacacsServerConfig,
    TacacsUser,
    sign_tacacs_generator_policy,
    sign_tacacs_safety_policy,
)

from .netconf_service import WorkbenchServiceError

_RECEIPT_SCHEMA = "tacacs-workbench-receipt/v1"
_EVIDENCE_SCHEMA = "tacacs-workbench-evidence/v1"
_SECRET_POLICY_ID = "workbench-tacacs-secret/v1"
_MAX_RECEIPTS = 10_000
_MAX_LEDGER_ITEMS = 200


class _AsyncRuntime:
    def __init__(self) -> None:
        self._ready = threading.Event()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread = threading.Thread(
            target=self._run,
            name="netverify-tacacs-runtime",
            daemon=True,
        )
        self._thread.start()
        if not self._ready.wait(timeout=5):
            raise RuntimeError("TACACS+ async runtime did not start")

    def submit(self, operation: Coroutine[Any, Any, Any], *, timeout: float = 45.0) -> Any:
        loop = self._loop
        if loop is None or not loop.is_running():
            operation.close()
            raise RuntimeError("TACACS+ async runtime is not running")
        future: Future[Any] = asyncio.run_coroutine_threadsafe(operation, loop)
        return future.result(timeout=timeout)

    def close(self) -> None:
        loop = self._loop
        if loop is None:
            return
        loop.call_soon_threadsafe(loop.stop)
        self._thread.join(timeout=5)
        self._loop = None

    def _run(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop
        self._ready.set()
        try:
            loop.run_forever()
        finally:
            pending = asyncio.all_tasks(loop)
            for task in pending:
                task.cancel()
            if pending:
                loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
            loop.close()


class _ReceiptStore:
    def __init__(self, root: Path) -> None:
        self._root = root.resolve()
        self._root.mkdir(parents=True, exist_ok=True)

    def save(self, receipt: dict[str, object]) -> None:
        receipt_id = _text(receipt.get("receipt_id"), "receipt_id")
        path = self._path(receipt_id)
        temporary = path.with_name(f"{path.name}.{os.getpid()}.partial")
        temporary.write_bytes(_canonical_json(receipt))
        os.replace(temporary, path)

    def get(self, receipt_id: str) -> dict[str, Any]:
        try:
            payload = json.loads(self._path(receipt_id).read_text(encoding="utf-8"))
        except FileNotFoundError as cause:
            raise WorkbenchServiceError(
                "TACACS_RECEIPT_NOT_FOUND", "TACACS+ 실행 기록을 찾을 수 없습니다.", status=404
            ) from cause
        except (OSError, UnicodeError, json.JSONDecodeError) as cause:
            raise WorkbenchServiceError(
                "TACACS_RECEIPT_INVALID", "TACACS+ 실행 기록을 읽을 수 없습니다."
            ) from cause
        if not isinstance(payload, dict) or payload.get("schema_version") != _RECEIPT_SCHEMA:
            raise WorkbenchServiceError(
                "TACACS_RECEIPT_INVALID", "TACACS+ 실행 기록 형식이 올바르지 않습니다."
            )
        return payload

    def list(self, project_id: str | None) -> tuple[dict[str, Any], ...]:
        records: list[dict[str, Any]] = []
        for path in self._root.glob("*.json"):
            if len(records) >= _MAX_RECEIPTS:
                break
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, UnicodeError, json.JSONDecodeError):
                continue
            if not isinstance(payload, dict) or payload.get("schema_version") != _RECEIPT_SCHEMA:
                continue
            if project_id is None or payload.get("project_id") == project_id:
                records.append(payload)
        records.sort(key=lambda item: int(item.get("ended_at_ns", 0)), reverse=True)
        return tuple(records)

    def _path(self, receipt_id: str) -> Path:
        if not receipt_id or any(character not in "0123456789abcdef-" for character in receipt_id):
            raise WorkbenchServiceError(
                "TACACS_RECEIPT_ID_INVALID", "TACACS+ 실행 기록 ID가 올바르지 않습니다."
            )
        path = (self._root / f"{receipt_id}.json").resolve()
        if path.parent != self._root:
            raise WorkbenchServiceError(
                "TACACS_RECEIPT_ID_INVALID", "TACACS+ 실행 기록 경로가 올바르지 않습니다."
            )
        return path


@dataclass(slots=True)
class _ServerRecord:
    server_id: str
    project_id: str
    credential_ref_id: str
    username: str
    authorized_command: str
    started_at_ns: int
    server: TacacsServer


class TacacsWorkbenchService:
    """Own loopback TACACS+ servers, generated sessions, receipts, and evidence."""

    def __init__(
        self,
        inventory: ProjectDeviceService,
        vault: InteractiveCredentialVault,
        protection: EvidenceProtectionService,
        receipts_root: Path,
    ) -> None:
        self._inventory = inventory
        self._vault = vault
        self._protection = protection
        self._receipts = _ReceiptStore(receipts_root)
        self._async = _AsyncRuntime()
        self._servers: dict[str, _ServerRecord] = {}
        self._closed = False

    def create_shared_secret_credential(
        self, *, label: str, shared_secret: str
    ) -> dict[str, object]:
        label = _text(label, "label")
        shared_secret = _text(shared_secret, "shared_secret")
        if len(shared_secret.encode("utf-8")) > 255:
            raise WorkbenchServiceError(
                "TACACS_SHARED_SECRET_INVALID", "TACACS+ 공유 비밀이 너무 깁니다."
            )
        credential_id = new_uuid7()
        secret = SecretValue(shared_secret)
        try:
            metadata = self._vault.create(
                credential_id,
                kind=CredentialKind.TACACS_SHARED_SECRET,
                label=label,
                public_fields={},
                secret_fields={"shared_secret": secret},
            )
        finally:
            secret.clear()
        return {
            "credential_id": metadata.credential_id,
            "kind": metadata.kind.value,
            "label": metadata.label,
            "version": metadata.version,
        }

    def start_server(
        self,
        *,
        project_id: str,
        bind_host: str,
        client_cidr: str,
        port: int,
        credential_ref_id: str,
        username: str,
        password: str,
        otp: str,
        authorized_command: str,
        authorized_argument: str,
        lease_seconds: int,
        max_requests_per_second: float,
        max_connections: int,
        max_sessions_per_connection: int,
        idle_timeout_seconds: float,
        response_delay_ms: float,
        drop_every_n: int,
        disconnect_every_n: int,
        lab_opt_in: bool,
    ) -> dict[str, object]:
        self._require_open()
        self._project(project_id)
        bind_host = _listener_address(bind_host)
        client_cidr = _allowed_client_cidr(client_cidr)
        if not lab_opt_in:
            raise WorkbenchServiceError(
                "TACACS_LAB_OPT_IN_REQUIRED", "TACACS+ 로컬 Lab 서버 시작 동의가 필요합니다."
            )
        if port == 49:
            raise WorkbenchServiceError(
                "TACACS_TCP49_PREFLIGHT_REQUIRED",
                "로컬 작업대에서는 Windows preflight 없이 TCP/49를 열지 않습니다.",
            )
        if port == 0:
            port = _free_tcp_port()
        if not 1 <= port <= 65_535 or not 1 <= lease_seconds <= 86_400:
            raise WorkbenchServiceError(
                "TACACS_SERVER_LIMIT_INVALID", "TACACS+ 포트 또는 lease가 올바르지 않습니다."
            )
        if not 0 < max_requests_per_second <= 10_000:
            raise WorkbenchServiceError(
                "TACACS_SERVER_LIMIT_INVALID", "TACACS+ 요청 제한이 올바르지 않습니다."
            )
        if not 1 <= max_connections <= 1_000 or not 1 <= max_sessions_per_connection <= 1_000:
            raise WorkbenchServiceError(
                "TACACS_SERVER_LIMIT_INVALID", "TACACS+ 연결 또는 세션 제한이 올바르지 않습니다."
            )
        username = _text(username, "username")
        password = _text(password, "password")
        authorized_command = _text(authorized_command, "authorized_command")
        shared_secret = self._resolve_secret(credential_ref_id)
        password_secret = SecretValue(password)
        otp_secret = SecretValue(otp) if otp else None
        fault = TacacsFaultProfile(
            response_delay_seconds=response_delay_ms / 1_000,
            drop_every_n=drop_every_n,
            disconnect_every_n=disconnect_every_n,
        )
        signer = Ed25519PrivateKey.generate()
        now_ns = time.time_ns()
        try:
            user = TacacsUser.from_secrets(
                username,
                password_secret,
                groups=("operators",),
                data_response=otp_secret,
            )
            rule_arguments = (
                () if not authorized_argument else (f"cmd-arg={authorized_argument}",)
            )
            policy = TacacsPolicySet(
                clients=(
                    TacacsClientBinding(
                        "workbench-nas",
                        (client_cidr,),
                        f"vault://interactive/{credential_ref_id}",
                        shared_secret,
                    ),
                ),
                users=(user,),
                authorization_rules=(
                    TacacsAuthorizationRule(
                        "allow-configured-command",
                        "allow",
                        users=(username,),
                        groups=("operators",),
                        services=("shell",),
                        privileges=(15,),
                        commands=(authorized_command,),
                        ordered_arguments=rule_arguments,
                    ),
                    TacacsAuthorizationRule("default-deny", "deny"),
                ),
            )
            safety = sign_tacacs_safety_policy(
                policy_id=f"workbench-tacacs-server-{new_uuid7()}",
                listener_host=bind_host,
                listener_port=port,
                client_cidrs=(client_cidr,),
                secret_policy_id=_SECRET_POLICY_ID,
                aaa_policy_sha256=policy.profile_sha256,
                fixture_profile_sha256=fault.profile_sha256,
                firewall_scope_id="interactive-lab",
                max_rate_per_second=max_requests_per_second,
                max_connections=max_connections,
                max_sessions_per_connection=max_sessions_per_connection,
                max_body_bytes=4096,
                lease_id=new_uuid7(),
                issued_at_ns=now_ns - 1_000_000_000,
                expires_at_ns=now_ns + lease_seconds * 1_000_000_000,
                private_key=signer,
            )
            server = TacacsServer(
                TacacsServerConfig(
                    bind_host,
                    port,
                    _SECRET_POLICY_ID,
                    idle_timeout_seconds=idle_timeout_seconds,
                    max_total_requests=max_connections * max_sessions_per_connection,
                    max_ledger_entries=min(
                        max_connections * max_sessions_per_connection, 100_000
                    ),
                ),
                policy,
                safety,
                signer.public_key(),
                fault_profile=fault,
            )
            return self._async.submit(
                self._start_server_async(
                    project_id,
                    credential_ref_id,
                    username,
                    authorized_command,
                    server,
                )
            )
        except WorkbenchServiceError:
            shared_secret.clear()
            raise
        except Exception as cause:
            shared_secret.clear()
            raise _service_error(cause, "TACACS_SERVER_START_FAILED") from cause
        finally:
            password_secret.clear()
            if otp_secret is not None:
                otp_secret.clear()

    async def _start_server_async(
        self,
        project_id: str,
        credential_ref_id: str,
        username: str,
        authorized_command: str,
        server: TacacsServer,
    ) -> dict[str, object]:
        await server.start()
        record = _ServerRecord(
            new_uuid7(),
            project_id,
            credential_ref_id,
            username,
            authorized_command,
            time.time_ns(),
            server,
        )
        self._servers[record.server_id] = record
        return _server_json(record)

    def list_servers(self, project_id: str) -> tuple[dict[str, object], ...]:
        self._require_open()
        self._project(project_id)
        return self._async.submit(self._list_servers_async(project_id))

    async def _list_servers_async(self, project_id: str) -> tuple[dict[str, object], ...]:
        return tuple(
            _server_json(record)
            for record in self._servers.values()
            if record.project_id == project_id
        )

    def stop_server(self, server_id: str) -> dict[str, object]:
        self._require_open()
        return self._async.submit(self._stop_server_async(_text(server_id, "server_id")))

    async def _stop_server_async(self, server_id: str) -> dict[str, object]:
        try:
            record = self._servers.pop(server_id)
        except KeyError as cause:
            raise WorkbenchServiceError(
                "TACACS_SERVER_NOT_FOUND", "실행 중인 TACACS+ 서버를 찾을 수 없습니다.", status=404
            ) from cause
        snapshot = _server_json(record)
        await record.server.close()
        for client in record.server.policy_set.clients:
            client.shared_secret.clear()
        return {**snapshot, "state": "STOPPED"}

    def run_generator(
        self,
        *,
        project_id: str,
        destination_port: int,
        credential_ref_id: str,
        action: str,
        username: str,
        password: str,
        otp: str,
        auth_type: str,
        command: str,
        command_argument: str,
        accounting_event: str,
        task_id: str,
        count: int,
        sessions_per_second: float,
        timeout_seconds: float,
        seed: int,
        single_connection: bool,
        lab_opt_in: bool,
    ) -> dict[str, object]:
        self._require_open()
        self._project(project_id)
        if not lab_opt_in:
            raise WorkbenchServiceError(
                "TACACS_GENERATOR_LAB_OPT_IN_REQUIRED",
                "TACACS+ 테스트 세션 전송 동의가 필요합니다.",
            )
        if action not in {"authentication", "authorization", "accounting"}:
            raise WorkbenchServiceError(
                "TACACS_ACTION_INVALID", "TACACS+ generator 작업이 올바르지 않습니다."
            )
        if not 1 <= destination_port <= 65_535 or not 1 <= count <= 100:
            raise WorkbenchServiceError(
                "TACACS_GENERATOR_LIMIT_INVALID", "대상 포트 또는 세션 수가 올바르지 않습니다."
            )
        if not 0 < sessions_per_second <= 500 or not 0.05 <= timeout_seconds <= 10:
            raise WorkbenchServiceError(
                "TACACS_GENERATOR_LIMIT_INVALID", "세션 속도 또는 Timeout이 올바르지 않습니다."
            )
        if not single_connection and count > 1:
            raise WorkbenchServiceError(
                "TACACS_SINGLE_CONNECT_REQUIRED",
                "여러 세션 실행에는 single-connection 협상이 필요합니다.",
            )
        username = _text(username, "username")
        shared_secret = self._resolve_secret(credential_ref_id)
        password_secret: SecretValue | None = None
        otp_secret: SecretValue | None = None
        try:
            if action == "authentication":
                if auth_type not in {"ascii", "pap"}:
                    raise WorkbenchServiceError(
                        "TACACS_AUTH_TYPE_INVALID", "TACACS+ 인증 유형은 ASCII 또는 PAP입니다."
                    )
                password_secret = SecretValue(_text(password, "password"))
                otp_secret = SecretValue(otp) if otp else None
                request = TacacsAuthenticationRequest(
                    "workbench-authentication",
                    auth_type,
                    username,
                    password_secret,
                    "ephemeral://workbench/tacacs-password",
                    otp_secret,
                    "ephemeral://workbench/tacacs-otp" if otp_secret is not None else None,
                )
            elif action == "authorization":
                arguments = ["service=shell", f"cmd={_text(command, 'command')}"]
                if command_argument:
                    arguments.append(f"cmd-arg={command_argument}")
                request = TacacsAuthorizationRequest(
                    "workbench-authorization", username, tuple(arguments)
                )
            else:
                arguments = (
                    "service=shell",
                    f"task_id={_text(task_id, 'task_id')}",
                    f"cmd={_text(command, 'command')}",
                )
                request = TacacsAccountingRequest(
                    "workbench-accounting",
                    username,
                    accounting_event,
                    arguments,
                )
            plan = TacacsGeneratorPlan(seed, count, sessions_per_second, (request,))
            signer = Ed25519PrivateKey.generate()
            now_ns = time.time_ns()
            duration = min(30.0, max(2.0, count / sessions_per_second + timeout_seconds + 1))
            safety = sign_tacacs_generator_policy(
                policy_id=f"workbench-tacacs-generator-{new_uuid7()}",
                destination_host="127.0.0.1",
                destination_port=destination_port,
                destination_cidrs=("127.0.0.0/8",),
                secret_policy_id=_SECRET_POLICY_ID,
                max_sessions=count,
                max_sessions_per_second=sessions_per_second,
                max_duration_seconds=duration,
                lease_id=new_uuid7(),
                issued_at_ns=now_ns - 1_000_000_000,
                expires_at_ns=now_ns + 60_000_000_000,
                private_key=signer,
            )
            generator = TacacsGenerator(
                TacacsGeneratorConfig(
                    destination_host="127.0.0.1",
                    destination_port=destination_port,
                    local_host="127.0.0.1",
                    secret_policy_id=_SECRET_POLICY_ID,
                    secret_reference=f"vault://interactive/{credential_ref_id}",
                    shared_secret=shared_secret,
                    connect_timeout_seconds=timeout_seconds,
                    response_timeout_seconds=timeout_seconds,
                    single_connection=single_connection,
                ),
                safety,
                signer.public_key(),
            )
            started_at_ns = time.time_ns()
            result = self._async.submit(
                generator.run(plan),
                timeout=min(45.0, duration + timeout_seconds + 5),
            )
            ended_at_ns = time.time_ns()
            result_json = _json_value(asdict(result))
            sessions = result_json.get("sessions", []) if isinstance(result_json, dict) else []
            statuses = [item.get("status") for item in sessions if isinstance(item, dict)]
            accepted = {"pass", "pass_add", "pass_repl", "success"}
            status = (
                "PASSED"
                if statuses and all(item in accepted for item in statuses)
                else "FAILED"
            )
            return self._commit_receipt(
                project_id=project_id,
                endpoint=f"127.0.0.1:{destination_port}",
                operation=action,
                status=status,
                request={
                    "action": action,
                    "username_sha256": hashlib.sha256(username.encode()).hexdigest(),
                    "auth_type": auth_type if action == "authentication" else None,
                    "command": command if action != "authentication" else None,
                    "command_argument": command_argument if action == "authorization" else None,
                    "accounting_event": accounting_event if action == "accounting" else None,
                    "task_id_sha256": (
                        hashlib.sha256(task_id.encode()).hexdigest()
                        if action == "accounting"
                        else None
                    ),
                    "count": count,
                    "sessions_per_second": sessions_per_second,
                    "seed": seed,
                    "single_connection": single_connection,
                },
                result={
                    "generator": result_json,
                    "plan": _json_value(plan.manifest),
                    "started_at_ns": started_at_ns,
                    "ended_at_ns": ended_at_ns,
                },
            )
        except WorkbenchServiceError:
            raise
        except Exception as cause:
            raise _service_error(cause, "TACACS_GENERATOR_FAILED") from cause
        finally:
            shared_secret.clear()
            if password_secret is not None:
                password_secret.clear()
            if otp_secret is not None:
                otp_secret.clear()

    def list_receipts(self, project_id: str | None = None) -> tuple[dict[str, Any], ...]:
        return self._receipts.list(project_id)

    def receipt_evidence(self, receipt_id: str) -> dict[str, Any]:
        receipt = self._receipts.get(receipt_id)
        artifact_id = receipt.get("artifact_id")
        if not isinstance(artifact_id, str) or not artifact_id:
            raise WorkbenchServiceError(
                "TACACS_EVIDENCE_UNAVAILABLE", "보호된 TACACS+ 증적이 없습니다.", status=404
            )
        now_ns = time.time_ns()
        plaintext = self._protection.decrypt_for_access(
            artifact_id,
            SecretAccessGrant(
                grant_id=new_uuid7(),
                artifact_id=artifact_id,
                actor="interactive-workbench",
                purpose=SecretAccessPurpose.VIEW,
                issued_at_ns=now_ns,
                expires_at_ns=now_ns + 60_000_000_000,
            ),
            purpose=SecretAccessPurpose.VIEW,
        )
        try:
            payload = json.loads(plaintext)
        except (UnicodeError, json.JSONDecodeError) as cause:
            raise WorkbenchServiceError(
                "TACACS_EVIDENCE_INVALID", "보호된 TACACS+ 증적을 읽을 수 없습니다."
            ) from cause
        if not isinstance(payload, dict):
            raise WorkbenchServiceError(
                "TACACS_EVIDENCE_INVALID", "보호된 TACACS+ 증적 형식이 올바르지 않습니다."
            )
        return payload

    def close(self) -> None:
        if self._closed:
            return
        try:
            self._async.submit(self._close_servers_async())
        finally:
            self._async.close()
            self._closed = True

    async def _close_servers_async(self) -> None:
        for server_id in tuple(self._servers):
            await self._stop_server_async(server_id)

    def _resolve_secret(self, credential_ref_id: str) -> SecretValue:
        credential_ref_id = _text(credential_ref_id, "credential_ref_id")
        try:
            resolved = self._vault.resolve(
                credential_ref_id,
                purpose=VaultAccessPurpose.TACACS_AUTH,
            )
        except Exception as cause:
            raise _service_error(cause, "TACACS_CREDENTIAL_RESOLVE_FAILED") from cause
        try:
            if resolved.metadata.kind is not CredentialKind.TACACS_SHARED_SECRET:
                raise WorkbenchServiceError(
                    "TACACS_CREDENTIAL_KIND_INVALID", "TACACS+ 공유 비밀 자격증명이 아닙니다."
                )
            return resolved.take_secret("shared_secret")
        finally:
            resolved.clear()

    def _project(self, project_id: str) -> None:
        if self._inventory.get_project(_text(project_id, "project_id")) is None:
            raise WorkbenchServiceError(
                "PROJECT_NOT_FOUND", "선택한 프로젝트를 찾을 수 없습니다.", status=404
            )

    def _require_open(self) -> None:
        if self._closed:
            raise WorkbenchServiceError(
                "TACACS_RUNTIME_CLOSED", "TACACS+ 작업대가 종료되었습니다.", status=503
            )

    def _commit_receipt(
        self,
        *,
        project_id: str,
        endpoint: str,
        operation: str,
        status: str,
        request: dict[str, object],
        result: dict[str, object],
    ) -> dict[str, object]:
        started_at_ns = int(result["started_at_ns"])
        ended_at_ns = int(result["ended_at_ns"])
        receipt_id = new_uuid7()
        metadata: dict[str, object] = {
            "schema_version": _RECEIPT_SCHEMA,
            "receipt_id": receipt_id,
            "project_id": project_id,
            "device_id": None,
            "device_name": "local-tacacs-lab",
            "endpoint_id": None,
            "endpoint": endpoint,
            "protocol": "tacacs",
            "operation": operation,
            "status": status,
            "started_at_ns": started_at_ns,
            "ended_at_ns": ended_at_ns,
            "duration_ms": round((ended_at_ns - started_at_ns) / 1_000_000, 3),
            "result_sha256": hashlib.sha256(_canonical_json(result)).hexdigest(),
            "error_code": None,
            "error_message": None,
        }
        artifact_id = new_uuid7()
        try:
            self._protection.protect(
                _canonical_json({"receipt": metadata, "request": request, "result": result}),
                project_id=project_id,
                artifact_id=artifact_id,
                schema_version=_EVIDENCE_SCHEMA,
                provenance_hash=hashlib.sha256(_canonical_json(metadata)).hexdigest(),
            )
        except Exception:
            artifact_id = ""
            metadata["status"] = "INCONCLUSIVE"
            metadata["error_code"] = "TACACS_EVIDENCE_COMMIT_FAILED"
            metadata["error_message"] = "TACACS+ 실행은 끝났지만 보호 증적 저장에 실패했습니다."
        metadata["artifact_id"] = artifact_id or None
        self._receipts.save(metadata)
        return {**metadata, "result": result}


def _server_json(record: _ServerRecord) -> dict[str, object]:
    server = record.server
    return {
        "server_id": record.server_id,
        "project_id": record.project_id,
        "credential_ref_id": record.credential_ref_id,
        "username": record.username,
        "authorized_command": record.authorized_command,
        "host": server.endpoint[0],
        "port": server.endpoint[1],
        "started_at_ns": record.started_at_ns,
        "state": "RUNNING",
        "protocol_security": server.protocol_security,
        "unsupported_authentication_types": list(server.unsupported_authentication_types),
        "policy_sha256": server.policy_set.profile_sha256,
        "fault_profile_sha256": server.fault_profile.profile_sha256,
        "stats": _json_value(asdict(server.stats)),
        "ledger": _json_value([asdict(item) for item in server.ledger[-_MAX_LEDGER_ITEMS:]]),
    }


def _free_tcp_port() -> int:
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])
    finally:
        probe.close()


def _service_error(cause: Exception, fallback_code: str) -> WorkbenchServiceError:
    code = str(getattr(cause, "code", fallback_code)).upper()
    message = str(getattr(cause, "message", "TACACS+ 작업을 완료하지 못했습니다."))
    return WorkbenchServiceError(code, message, status=502)


def _text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise WorkbenchServiceError("TACACS_INPUT_INVALID", f"{label} 값이 올바르지 않습니다.")
    return value


def _listener_address(value: object) -> str:
    try:
        address = ipaddress.ip_address(_text(value, "bind_host"))
    except ValueError as cause:
        raise WorkbenchServiceError(
            "TACACS_BIND_HOST_INVALID", "TACACS+ 수신 주소는 단일 IP 주소여야 합니다."
        ) from cause
    if address.is_unspecified or address.is_multicast:
        raise WorkbenchServiceError(
            "TACACS_BIND_HOST_INVALID", "TACACS+ 수신 주소는 로컬 NIC의 단일 주소여야 합니다."
        )
    return str(address)


def _allowed_client_cidr(value: object) -> str:
    try:
        network = ipaddress.ip_network(_text(value, "client_cidr"), strict=False)
    except ValueError as cause:
        raise WorkbenchServiceError(
            "TACACS_CLIENT_CIDR_INVALID", "허용 클라이언트 CIDR 형식이 올바르지 않습니다."
        ) from cause
    if network.is_multicast:
        raise WorkbenchServiceError(
            "TACACS_CLIENT_CIDR_INVALID", "멀티캐스트 클라이언트 범위는 허용하지 않습니다."
        )
    return str(network)


def _json_value(value: object) -> Any:
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, dict):
        return {str(key): _json_value(item) for key, item in value.items()}
    if isinstance(value, tuple | list):
        return [_json_value(item) for item in value]
    return value


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        _json_value(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
