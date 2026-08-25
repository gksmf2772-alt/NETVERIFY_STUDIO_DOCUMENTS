"""Product-facing loopback FTP, explicit FTPS, and TFTP workflows."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import os
import threading
import time
from collections.abc import Coroutine
from concurrent.futures import Future
from dataclasses import asdict, dataclass
from enum import Enum
from pathlib import Path
from typing import Any

from netverify.engine import ProjectDeviceService
from netverify.file_transfer import (
    ExplicitFtpsClient,
    ExplicitFtpsTlsPolicy,
    FtpClient,
    FtpClientConfig,
    FtpCredentials,
    FtpDataMode,
    FtpLegacyCleartextPolicy,
    FtpPasswordRecord,
    FtpPermission,
    FtpServer,
    FtpServerConfig,
    FtpServerUser,
    FtpTransferMode,
    TftpClient,
    TftpClientConfig,
    TftpServer,
    TftpServerConfig,
)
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

from .netconf_service import WorkbenchServiceError

_RECEIPT_SCHEMA = "file-transfer-workbench-receipt/v1"
_EVIDENCE_SCHEMA = "file-transfer-workbench-evidence/v1"
_MAX_RECEIPTS = 10_000
_DEFAULT_CIPHERS = (
    "TLS_AES_256_GCM_SHA384",
    "TLS_AES_128_GCM_SHA256",
    "ECDHE-RSA-AES256-GCM-SHA384",
    "ECDHE-RSA-AES128-GCM-SHA256",
)


class _AsyncRuntime:
    def __init__(self) -> None:
        self._ready = threading.Event()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread = threading.Thread(
            target=self._run, name="netverify-file-transfer-runtime", daemon=True
        )
        self._thread.start()
        if not self._ready.wait(timeout=5):
            raise RuntimeError("File transfer async runtime did not start")

    def submit(self, operation: Coroutine[Any, Any, Any], *, timeout: float = 90.0) -> Any:
        loop = self._loop
        if loop is None or not loop.is_running():
            operation.close()
            raise RuntimeError("File transfer async runtime is not running")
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
                "FILE_TRANSFER_RECEIPT_NOT_FOUND",
                "파일 전송 실행 기록을 찾을 수 없습니다.",
                status=404,
            ) from cause
        except (OSError, UnicodeError, json.JSONDecodeError) as cause:
            raise WorkbenchServiceError(
                "FILE_TRANSFER_RECEIPT_INVALID", "파일 전송 실행 기록을 읽을 수 없습니다."
            ) from cause
        if not isinstance(payload, dict) or payload.get("schema_version") != _RECEIPT_SCHEMA:
            raise WorkbenchServiceError(
                "FILE_TRANSFER_RECEIPT_INVALID", "파일 전송 실행 기록 형식이 올바르지 않습니다."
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
                "FILE_TRANSFER_RECEIPT_ID_INVALID", "파일 전송 실행 기록 ID가 올바르지 않습니다."
            )
        path = (self._root / f"{receipt_id}.json").resolve()
        if path.parent != self._root:
            raise WorkbenchServiceError(
                "FILE_TRANSFER_RECEIPT_ID_INVALID", "파일 전송 실행 기록 경로가 올바르지 않습니다."
            )
        return path


@dataclass(slots=True)
class _LocalServer:
    server_id: str
    project_id: str
    protocol: str
    host: str
    port: int
    root: str
    started_at_ns: int
    server: FtpServer | TftpServer


class FileTransferWorkbenchService:
    """Execute bounded file transfers and own loopback-only test servers."""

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
        self._servers: dict[str, _LocalServer] = {}
        self._closed = False

    def create_password_credential(
        self, *, label: str, username: str, password: str
    ) -> dict[str, object]:
        credential_id = new_uuid7()
        secret = SecretValue(_text(password, "password"))
        try:
            metadata = self._vault.create(
                credential_id,
                kind=CredentialKind.FILE_TRANSFER_PASSWORD,
                label=_text(label, "label"),
                public_fields={"username": _text(username, "username")},
                secret_fields={"password": secret},
            )
        finally:
            secret.clear()
        return {
            "credential_id": metadata.credential_id,
            "kind": metadata.kind.value,
            "label": metadata.label,
            "public_fields": dict(metadata.public_fields),
            "version": metadata.version,
        }

    def list_servers(self, project_id: str) -> tuple[dict[str, object], ...]:
        self._project(project_id)
        return tuple(
            _server_json(server)
            for server in self._servers.values()
            if server.project_id == project_id
        )

    def start_server(
        self,
        *,
        project_id: str,
        protocol: str,
        root_path: str,
        port: int,
        credential_ref_id: str = "",
        allow_overwrite: bool,
        passive_port_min: int,
        passive_port_max: int,
        lab_opt_in: bool,
    ) -> dict[str, object]:
        self._require_open()
        self._project(project_id)
        selected = _protocol(protocol, server=True)
        if not lab_opt_in:
            raise WorkbenchServiceError(
                "FILE_TRANSFER_LAB_OPT_IN_REQUIRED",
                "평문 로컬 파일 전송 서버 시작에는 Lab 대상 동의가 필요합니다.",
            )
        root = _directory(root_path)
        if not 0 <= port <= 65535:
            raise WorkbenchServiceError(
                "FILE_TRANSFER_PORT_INVALID", "서버 포트가 올바르지 않습니다."
            )
        server_id = new_uuid7()
        try:
            if selected == "ftp":
                username, password = self._resolve_password(credential_ref_id)
                try:
                    password_record = FtpPasswordRecord.from_secret(password)
                finally:
                    password.clear()
                user = FtpServerUser(
                    user_reference=credential_ref_id,
                    username=username,
                    password=password_record,
                    root=root,
                    permissions=frozenset(FtpPermission),
                    quota_bytes=64 * 1024 * 1024,
                    max_file_bytes=16 * 1024 * 1024,
                    passive_port_min=passive_port_min,
                    passive_port_max=passive_port_max,
                    allow_overwrite=allow_overwrite,
                )
                server: FtpServer | TftpServer = FtpServer(
                    FtpServerConfig(
                        host="127.0.0.1",
                        port=port,
                        users=(user,),
                        cleartext_policy=FtpLegacyCleartextPolicy(
                            enabled=True,
                            expires_unix=int(time.time()) + 60 * 60,
                            approval_id=server_id,
                            reason="interactive loopback Lab server",
                        ),
                        passive_port_min=passive_port_min,
                        passive_port_max=passive_port_max,
                        allow_active=True,
                    )
                )
            else:
                server = TftpServer(
                    TftpServerConfig(
                        root=root,
                        host="127.0.0.1",
                        port=port,
                        allow_overwrite=allow_overwrite,
                    )
                )
            host, bound_port = self._async.submit(server.start())
        except WorkbenchServiceError:
            raise
        except Exception as cause:
            raise WorkbenchServiceError(
                "FILE_TRANSFER_SERVER_START_FAILED",
                "로컬 파일 전송 서버를 시작하지 못했습니다.",
                status=502,
            ) from cause
        record = _LocalServer(
            server_id, project_id, selected, host, bound_port, str(root), time.time_ns(), server
        )
        self._servers[server_id] = record
        return _server_json(record)

    def stop_server(self, server_id: str) -> dict[str, object]:
        self._require_open()
        try:
            record = self._servers.pop(_text(server_id, "server_id"))
        except KeyError as cause:
            raise WorkbenchServiceError(
                "FILE_TRANSFER_SERVER_NOT_FOUND",
                "실행 중인 파일 전송 서버를 찾을 수 없습니다.",
                status=404,
            ) from cause
        try:
            self._async.submit(record.server.close())
        except Exception as cause:
            raise WorkbenchServiceError(
                "FILE_TRANSFER_SERVER_STOP_FAILED",
                "파일 전송 서버를 완전히 중지하지 못했습니다.",
                status=502,
            ) from cause
        return {**_server_json(record), "state": "STOPPED"}

    def execute(
        self,
        *,
        project_id: str,
        protocol: str,
        host: str,
        port: int,
        operation: str,
        credential_ref_id: str = "",
        remote_path: str = "",
        secondary_remote_path: str = "",
        local_path: str = "",
        secondary_local_path: str = "",
        data_mode: str = "passive",
        transfer_mode: str = "image",
        verify_redownload: bool = True,
        allow_overwrite: bool = False,
        trust_store_path: str = "",
        expected_server_identity: str = "",
        cipher_allowlist: tuple[str, ...] = _DEFAULT_CIPHERS,
        pinned_certificate_sha256: str = "",
        client_certificate_path: str = "",
        client_private_key_path: str = "",
        client_private_key_password: str = "",
        lab_opt_in: bool,
    ) -> dict[str, object]:
        self._require_open()
        self._project(project_id)
        selected = _protocol(protocol, server=False)
        address = _loopback_host(host)
        if not 1 <= port <= 65535:
            raise WorkbenchServiceError(
                "FILE_TRANSFER_PORT_INVALID", "대상 포트가 올바르지 않습니다."
            )
        if not lab_opt_in:
            raise WorkbenchServiceError(
                "FILE_TRANSFER_LAB_OPT_IN_REQUIRED",
                "루프백 파일 전송 실행에는 Lab 대상 동의가 필요합니다.",
            )
        started_at_ns = time.time_ns()
        request = {
            "protocol": selected,
            "host": address,
            "port": port,
            "operation": operation,
            "remote_path": remote_path,
            "secondary_remote_path": secondary_remote_path,
            "local_path": local_path,
            "secondary_local_path": secondary_local_path,
            "data_mode": data_mode,
            "transfer_mode": transfer_mode,
            "verify_redownload": verify_redownload,
            "allow_overwrite": allow_overwrite,
            "credential_ref_id": credential_ref_id or None,
        }
        try:
            if selected == "tftp":
                result = self._async.submit(
                    self._execute_tftp(
                        address,
                        port,
                        operation,
                        remote_path,
                        local_path,
                        verify_redownload,
                        allow_overwrite,
                    )
                )
            else:
                username, password = self._resolve_password(credential_ref_id)
                key_password = (
                    SecretValue(client_private_key_password)
                    if client_private_key_password
                    else None
                )
                try:
                    result = self._async.submit(
                        self._execute_ftp(
                            selected,
                            address,
                            port,
                            FtpCredentials(username, password),
                            operation,
                            remote_path,
                            secondary_remote_path,
                            local_path,
                            secondary_local_path,
                            data_mode,
                            transfer_mode,
                            verify_redownload,
                            trust_store_path,
                            expected_server_identity,
                            cipher_allowlist,
                            pinned_certificate_sha256,
                            client_certificate_path,
                            client_private_key_path,
                            key_password,
                        )
                    )
                finally:
                    password.clear()
                    if key_password is not None:
                        key_password.clear()
        except WorkbenchServiceError:
            raise
        except Exception as cause:
            code = getattr(cause, "code", "FILE_TRANSFER_OPERATION_FAILED")
            raise WorkbenchServiceError(
                str(code).upper(), "파일 전송 작업을 완료하지 못했습니다.", status=502
            ) from cause
        ended_at_ns = time.time_ns()
        return self._commit_receipt(
            project_id=project_id,
            protocol=selected,
            endpoint=f"{address}:{port}",
            operation=operation,
            request=request,
            result=result,
            started_at_ns=started_at_ns,
            ended_at_ns=ended_at_ns,
        )

    async def _execute_ftp(
        self,
        protocol: str,
        host: str,
        port: int,
        credentials: FtpCredentials,
        operation: str,
        remote_path: str,
        secondary_remote_path: str,
        local_path: str,
        secondary_local_path: str,
        data_mode: str,
        transfer_mode: str,
        verify_redownload: bool,
        trust_store_path: str,
        expected_server_identity: str,
        cipher_allowlist: tuple[str, ...],
        pinned_certificate_sha256: str,
        client_certificate_path: str,
        client_private_key_path: str,
        client_private_key_password: SecretValue | None,
    ) -> dict[str, object]:
        config = FtpClientConfig(host=host, port=port)
        if protocol == "ftps-explicit":
            policy = ExplicitFtpsTlsPolicy(
                trust_store_path=_file(trust_store_path, "FTPS CA"),
                expected_server_identity=_text(
                    expected_server_identity, "expected_server_identity"
                ),
                cipher_allowlist=tuple(_text(item, "cipher") for item in cipher_allowlist),
                pinned_certificate_sha256=pinned_certificate_sha256 or None,
                client_certificate_path=_optional_file(
                    client_certificate_path, "client certificate"
                ),
                client_private_key_path=_optional_file(
                    client_private_key_path, "client private key"
                ),
                client_private_key_password=client_private_key_password,
            )
            client: FtpClient = await ExplicitFtpsClient.connect(config, credentials, policy)
        else:
            client = await FtpClient.connect(config, credentials)
        mode = FtpDataMode(data_mode)
        transfer = FtpTransferMode(transfer_mode)
        try:
            if operation == "list":
                listed = await client.list(remote_path or None, data_mode=mode)
                result: dict[str, object] = {
                    "listing": listed.data.decode("utf-8", errors="replace"),
                    "ledger": _json_value(asdict(listed.ledger)),
                }
            elif operation == "download":
                ledger = await client.download_file(
                    _text(remote_path, "remote_path"),
                    _path(local_path, "local_path"),
                    transfer_mode=transfer,
                    data_mode=mode,
                )
                result = {"ledger": _json_value(asdict(ledger))}
            elif operation == "resume":
                ledger = await client.resume_file(
                    _text(remote_path, "remote_path"),
                    _file(local_path, "existing prefix"),
                    _path(secondary_local_path, "destination"),
                    data_mode=mode,
                )
                result = {"ledger": _json_value(asdict(ledger))}
            elif operation == "upload":
                ledger = await client.upload_file(
                    _file(local_path, "upload source"),
                    _text(remote_path, "remote_path"),
                    transfer_mode=transfer,
                    data_mode=mode,
                    verify_redownload=verify_redownload,
                )
                result = {"ledger": _json_value(asdict(ledger))}
            elif operation == "rename":
                replies = await client.rename(
                    _text(remote_path, "remote_path"),
                    _text(secondary_remote_path, "secondary_remote_path"),
                )
                result = {"replies": _json_value([asdict(reply) for reply in replies])}
            elif operation == "delete":
                result = {
                    "reply": _json_value(
                        asdict(await client.delete(_text(remote_path, "remote_path")))
                    )
                }
            else:
                raise WorkbenchServiceError(
                    "FILE_TRANSFER_OPERATION_INVALID", "FTP/FTPS 작업 종류가 올바르지 않습니다."
                )
            if isinstance(client, ExplicitFtpsClient):
                result["tls_evidence"] = _json_value([asdict(item) for item in client.tls_evidence])
            return result
        finally:
            await client.close()

    async def _execute_tftp(
        self,
        host: str,
        port: int,
        operation: str,
        remote_path: str,
        local_path: str,
        verify_redownload: bool,
        allow_overwrite: bool,
    ) -> dict[str, object]:
        client = TftpClient(
            TftpClientConfig(
                server_host=host,
                server_port=port,
                local_host="127.0.0.1",
                allow_overwrite=allow_overwrite,
            )
        )
        if operation == "rrq":
            ledger = await client.rrq(
                _text(remote_path, "remote_path"), _path(local_path, "local_path")
            )
        elif operation == "wrq":
            ledger = await client.wrq_file(
                _file(local_path, "upload source"),
                _text(remote_path, "remote_path"),
                verify_redownload=verify_redownload,
            )
        else:
            raise WorkbenchServiceError(
                "FILE_TRANSFER_OPERATION_INVALID", "TFTP 작업은 RRQ 또는 WRQ여야 합니다."
            )
        return {"ledger": _json_value(asdict(ledger))}

    def list_receipts(self, project_id: str | None = None) -> tuple[dict[str, Any], ...]:
        return self._receipts.list(project_id)

    def receipt_evidence(self, receipt_id: str) -> dict[str, Any]:
        receipt = self._receipts.get(receipt_id)
        artifact_id = receipt.get("artifact_id")
        if not isinstance(artifact_id, str) or not artifact_id:
            raise WorkbenchServiceError(
                "FILE_TRANSFER_EVIDENCE_UNAVAILABLE",
                "보호된 파일 전송 증적이 없습니다.",
                status=404,
            )
        now = time.time_ns()
        plaintext = self._protection.decrypt_for_access(
            artifact_id,
            SecretAccessGrant(
                grant_id=new_uuid7(),
                artifact_id=artifact_id,
                actor="interactive-workbench",
                purpose=SecretAccessPurpose.VIEW,
                issued_at_ns=now,
                expires_at_ns=now + 60_000_000_000,
            ),
            purpose=SecretAccessPurpose.VIEW,
        )
        try:
            payload = json.loads(plaintext)
        except (UnicodeError, json.JSONDecodeError) as cause:
            raise WorkbenchServiceError(
                "FILE_TRANSFER_EVIDENCE_INVALID", "보호된 파일 전송 증적을 읽을 수 없습니다."
            ) from cause
        if not isinstance(payload, dict):
            raise WorkbenchServiceError(
                "FILE_TRANSFER_EVIDENCE_INVALID", "보호된 파일 전송 증적 형식이 올바르지 않습니다."
            )
        return payload

    def close(self) -> None:
        if self._closed:
            return
        try:
            self._async.submit(self._close_servers())
        finally:
            self._servers.clear()
            self._async.close()
            self._closed = True

    async def _close_servers(self) -> None:
        for record in tuple(self._servers.values()):
            await record.server.close()

    def _resolve_password(self, credential_ref_id: str) -> tuple[str, SecretValue]:
        resolved = self._vault.resolve(
            _text(credential_ref_id, "credential_ref_id"),
            purpose=VaultAccessPurpose.FILE_TRANSFER_AUTH,
        )
        try:
            if resolved.metadata.kind is not CredentialKind.FILE_TRANSFER_PASSWORD:
                raise WorkbenchServiceError(
                    "FILE_TRANSFER_CREDENTIAL_KIND", "파일 전송용 비밀번호 자격증명이 아닙니다."
                )
            username = _text(resolved.metadata.public_fields.get("username"), "username")
            password = resolved.take_secret("password")
            return username, password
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
                "FILE_TRANSFER_RUNTIME_CLOSED", "파일 전송 런타임이 종료되었습니다.", status=503
            )

    def _commit_receipt(
        self,
        *,
        project_id: str,
        protocol: str,
        endpoint: str,
        operation: str,
        request: dict[str, object],
        result: dict[str, object],
        started_at_ns: int,
        ended_at_ns: int,
    ) -> dict[str, object]:
        receipt_id = new_uuid7()
        metadata: dict[str, object] = {
            "schema_version": _RECEIPT_SCHEMA,
            "receipt_id": receipt_id,
            "project_id": project_id,
            "device_id": None,
            "device_name": "local-file-transfer",
            "endpoint_id": None,
            "endpoint": endpoint,
            "protocol": protocol,
            "operation": operation,
            "status": "PASSED",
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
            metadata["error_code"] = "FILE_TRANSFER_EVIDENCE_COMMIT_FAILED"
            metadata["error_message"] = "전송은 끝났지만 보호 증적 저장에 실패했습니다."
        metadata["artifact_id"] = artifact_id or None
        self._receipts.save(metadata)
        return {**metadata, "result": result}


def _server_json(server: _LocalServer) -> dict[str, object]:
    return {
        "server_id": server.server_id,
        "project_id": server.project_id,
        "protocol": server.protocol,
        "host": server.host,
        "port": server.port,
        "root": server.root,
        "started_at_ns": server.started_at_ns,
        "state": "RUNNING",
    }


def _protocol(value: str, *, server: bool) -> str:
    selected = _text(value, "protocol").casefold()
    allowed = {"ftp", "tftp"} if server else {"ftp", "ftps-explicit", "tftp"}
    if selected not in allowed:
        raise WorkbenchServiceError(
            "FILE_TRANSFER_PROTOCOL_INVALID", "지원하지 않는 파일 전송 프로토콜입니다."
        )
    return selected


def _loopback_host(value: str) -> str:
    try:
        address = ipaddress.ip_address(_text(value, "host"))
    except ValueError as cause:
        raise WorkbenchServiceError(
            "FILE_TRANSFER_HOST_INVALID", "대상은 IP 리터럴이어야 합니다."
        ) from cause
    if not address.is_loopback:
        raise WorkbenchServiceError(
            "FILE_TRANSFER_LOOPBACK_REQUIRED", "현재 GUI 파일 전송은 루프백 대상만 허용합니다."
        )
    return str(address)


def _directory(value: str) -> Path:
    path = Path(_text(value, "root_path")).expanduser().resolve()
    if not path.is_dir():
        raise WorkbenchServiceError(
            "FILE_TRANSFER_DIRECTORY_INVALID", "서버 루트 디렉터리를 찾을 수 없습니다."
        )
    return path


def _file(value: str, label: str) -> Path:
    path = Path(_text(value, label)).expanduser().resolve()
    if not path.is_file():
        raise WorkbenchServiceError(
            "FILE_TRANSFER_FILE_INVALID", f"{label} 파일을 찾을 수 없습니다."
        )
    return path


def _optional_file(value: str, label: str) -> Path | None:
    return None if not value else _file(value, label)


def _path(value: str, label: str) -> Path:
    path = Path(_text(value, label)).expanduser().resolve()
    if not path.parent.is_dir():
        raise WorkbenchServiceError(
            "FILE_TRANSFER_DESTINATION_INVALID", f"{label}의 상위 디렉터리를 찾을 수 없습니다."
        )
    return path


def _text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise WorkbenchServiceError(
            "FILE_TRANSFER_INPUT_INVALID", f"{label} 값이 올바르지 않습니다."
        )
    return value


def _json_value(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, dict):
        return {str(key): _json_value(item) for key, item in value.items()}
    if isinstance(value, tuple | list):
        return [_json_value(item) for item in value]
    return value


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        _json_value(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
