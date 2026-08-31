"""Product-facing FTP, explicit FTPS, and TFTP Lab workflows."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import os
import posixpath
import re
import stat
import threading
import time
from collections.abc import Coroutine
from concurrent.futures import Future
from dataclasses import asdict, dataclass
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any

import asyncssh

from netverify.device_cli import (
    CliHostTrustMode,
    CliHostTrustPolicy,
    CliPasswordCredential,
    CliSshEndpoint,
    CliSshError,
    CliSshSession,
    DeviceCliProfile,
)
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
from netverify.storage import DeviceRecord, EndpointRecord, new_uuid7

from .netconf_service import WorkbenchServiceError

_RECEIPT_SCHEMA = "file-transfer-workbench-receipt/v1"
_EVIDENCE_SCHEMA = "file-transfer-workbench-evidence/v1"
_MAX_RECEIPTS = 10_000
_MAX_SFTP_ENTRIES = 5_000
_MAX_SFTP_UPLOAD_FILES = 64
_MAX_SFTP_UPLOAD_BYTES = 512 * 1024 * 1024
_DEFAULT_CIPHERS = (
    "TLS_AES_256_GCM_SHA384",
    "TLS_AES_128_GCM_SHA256",
    "ECDHE-RSA-AES256-GCM-SHA384",
    "ECDHE-RSA-AES128-GCM-SHA256",
)
_FTP_UNIX_LISTING = re.compile(
    r"^(?P<permissions>[bcdlps-][rwxStTs-]{9})\s+\d+\s+"
    r"(?P<owner>\S+)\s+(?P<group>\S+)\s+(?P<size>\d+)\s+"
    r"(?P<month>\S+)\s+(?P<day>\d{1,2})\s+(?P<clock>\S+)\s+(?P<name>.+)$"
)
_FTP_DOS_LISTING = re.compile(
    r"^(?P<date>\d{1,2}[-/]\d{1,2}[-/]\d{2,4})\s+"
    r"(?P<clock>\d{1,2}:\d{2}\s*[AP](?:M)?)\s+"
    r"(?P<size_or_dir><DIR>|\d+)\s+(?P<name>.+)$",
    re.IGNORECASE,
)
_FTP_LISTING_NOISE = re.compile(
    r"^(?:directory\s+of\s+.+|volume\s+in\s+drive\s+.+|"
    r"\d+\s+file\(s\).+|\d+\s+dir\(s\).+)$",
    re.IGNORECASE,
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


@dataclass(slots=True)
class _SftpSession:
    session_id: str
    project_id: str
    device: DeviceRecord
    endpoint: EndpointRecord
    home_path: str
    connected_at_ns: int
    ssh_session: CliSshSession
    client: Any


class _SftpCredentialResolver:
    def __init__(self, vault: InteractiveCredentialVault) -> None:
        self._vault = vault

    async def resolve(self, credential_ref: str) -> CliPasswordCredential:
        metadata = self._vault.get_metadata(credential_ref)
        if metadata.kind is CredentialKind.CLI_PASSWORD:
            purpose = VaultAccessPurpose.CLI_AUTH
        elif metadata.kind is CredentialKind.FILE_TRANSFER_PASSWORD:
            purpose = VaultAccessPurpose.FILE_TRANSFER_AUTH
        else:
            raise WorkbenchServiceError(
                "SFTP_CREDENTIAL_KIND_INVALID",
                "SFTP에는 SSH 또는 파일 전송 비밀번호 자격 증명이 필요합니다.",
            )
        resolved = self._vault.resolve(credential_ref, purpose=purpose)
        try:
            username = _text(resolved.metadata.public_fields.get("username"), "username")
            password = resolved.take_secret("password")
            return CliPasswordCredential(username, password)
        finally:
            resolved.clear()


class FileTransferWorkbenchService:
    """Execute bounded Lab transfers and own explicitly approved test servers."""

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
        self._sftp_sessions: dict[str, _SftpSession] = {}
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

    def list_sftp_targets(self, project_id: str) -> tuple[dict[str, object], ...]:
        project_id = _text(project_id, "project_id")
        inventory = self._inventory.get_project_inventory(project_id)
        if inventory is None:
            raise WorkbenchServiceError(
                "PROJECT_NOT_FOUND", "선택한 프로젝트를 찾을 수 없습니다.", status=404
            )
        targets: list[dict[str, object]] = []
        for item in inventory.devices:
            for endpoint in item.endpoints:
                if endpoint.protocol.casefold() != "ssh":
                    continue
                targets.append(_sftp_target_json(item.device, endpoint))
        targets.sort(key=lambda target: str(target["endpoint_id"]), reverse=True)
        return tuple(targets)

    def list_sftp_sessions(self, project_id: str) -> tuple[dict[str, object], ...]:
        self._project(project_id)
        return tuple(
            _sftp_session_json(record)
            for record in self._sftp_sessions.values()
            if record.project_id == project_id
        )

    def connect_sftp(self, *, project_id: str, endpoint_id: str) -> dict[str, object]:
        self._require_open()
        project_id = _text(project_id, "project_id")
        device, endpoint, settings = self._sftp_target(project_id, endpoint_id)
        session_id = new_uuid7()
        try:
            record, directory = self._async.submit(
                self._connect_sftp_async(
                    session_id=session_id,
                    project_id=project_id,
                    device=device,
                    endpoint=endpoint,
                    settings=settings,
                )
            )
        except WorkbenchServiceError:
            raise
        except Exception as cause:
            raise _sftp_failure(cause, "SFTP 연결을 완료하지 못했습니다.") from cause
        self._sftp_sessions[session_id] = record
        return {"session": _sftp_session_json(record), "directory": directory}

    def disconnect_sftp(self, session_id: str) -> dict[str, object]:
        self._require_open()
        record = self._sftp_session(session_id, remove=True)
        try:
            self._async.submit(self._close_sftp_session(record))
        except Exception as cause:
            raise _sftp_failure(cause, "SFTP 연결을 완전히 종료하지 못했습니다.") from cause
        return {**_sftp_session_json(record), "state": "DISCONNECTED"}

    def browse_sftp(self, *, session_id: str, path: str) -> dict[str, object]:
        self._require_open()
        record = self._sftp_session(session_id)
        try:
            return self._async.submit(self._browse_sftp_async(record, path))
        except WorkbenchServiceError:
            raise
        except Exception as cause:
            raise _sftp_failure(cause, "원격 디렉터리를 불러오지 못했습니다.") from cause

    def upload_sftp(
        self,
        *,
        session_id: str,
        local_paths: tuple[str, ...],
        remote_directory: str,
        allow_overwrite: bool,
    ) -> dict[str, object]:
        self._require_open()
        record = self._sftp_session(session_id)
        sources, total_bytes = _sftp_upload_sources(local_paths)
        started_at_ns = time.time_ns()
        try:
            result = self._async.submit(
                self._upload_sftp_async(
                    record,
                    sources,
                    remote_directory,
                    allow_overwrite=allow_overwrite,
                ),
                timeout=3600,
            )
        except WorkbenchServiceError:
            raise
        except Exception as cause:
            raise _sftp_failure(cause, "SFTP 업로드를 완료하지 못했습니다.") from cause
        ended_at_ns = time.time_ns()
        result["total_bytes"] = total_bytes
        return self._commit_receipt(
            project_id=record.project_id,
            protocol="sftp",
            endpoint=f"{record.endpoint.host}:{record.endpoint.port}",
            operation="upload",
            request={
                "local_paths": [str(path) for path in sources],
                "remote_directory": remote_directory,
                "allow_overwrite": allow_overwrite,
            },
            result=result,
            started_at_ns=started_at_ns,
            ended_at_ns=ended_at_ns,
            device_id=record.device.id,
            device_name=record.device.name,
            endpoint_id=record.endpoint.id,
        )

    def download_sftp(
        self,
        *,
        session_id: str,
        remote_path: str,
        local_path: str,
        allow_overwrite: bool,
    ) -> dict[str, object]:
        self._require_open()
        record = self._sftp_session(session_id)
        destination = _sftp_download_destination(local_path, allow_overwrite=allow_overwrite)
        started_at_ns = time.time_ns()
        try:
            result = self._async.submit(
                self._download_sftp_async(record, remote_path, destination), timeout=3600
            )
        except WorkbenchServiceError:
            raise
        except Exception as cause:
            raise _sftp_failure(cause, "SFTP 다운로드를 완료하지 못했습니다.") from cause
        ended_at_ns = time.time_ns()
        result["sha256"] = _sha256_file(destination)
        return self._commit_receipt(
            project_id=record.project_id,
            protocol="sftp",
            endpoint=f"{record.endpoint.host}:{record.endpoint.port}",
            operation="download",
            request={"remote_path": remote_path, "local_path": str(destination)},
            result=result,
            started_at_ns=started_at_ns,
            ended_at_ns=ended_at_ns,
            device_id=record.device.id,
            device_name=record.device.name,
            endpoint_id=record.endpoint.id,
        )

    def create_sftp_directory(
        self, *, session_id: str, parent_path: str, name: str
    ) -> dict[str, object]:
        self._require_open()
        record = self._sftp_session(session_id)
        directory_name = _sftp_component(name)
        started_at_ns = time.time_ns()
        try:
            result = self._async.submit(
                self._create_sftp_directory_async(record, parent_path, directory_name)
            )
        except WorkbenchServiceError:
            raise
        except Exception as cause:
            raise _sftp_failure(cause, "원격 디렉터리를 만들지 못했습니다.") from cause
        ended_at_ns = time.time_ns()
        return self._commit_receipt(
            project_id=record.project_id,
            protocol="sftp",
            endpoint=f"{record.endpoint.host}:{record.endpoint.port}",
            operation="mkdir",
            request={"parent_path": parent_path, "name": directory_name},
            result=result,
            started_at_ns=started_at_ns,
            ended_at_ns=ended_at_ns,
            device_id=record.device.id,
            device_name=record.device.name,
            endpoint_id=record.endpoint.id,
        )

    async def _connect_sftp_async(
        self,
        *,
        session_id: str,
        project_id: str,
        device: DeviceRecord,
        endpoint: EndpointRecord,
        settings: dict[str, Any],
    ) -> tuple[_SftpSession, dict[str, object]]:
        timeout = max(1.0, min(120.0, endpoint.timeout_ms / 1000))
        trust = CliHostTrustPolicy(
            policy_id=f"sftp:{endpoint.id}",
            mode=CliHostTrustMode.PINNED_SHA256,
            pinned_sha256=_text(settings.get("pinned_sha256"), "pinned_sha256"),
        )
        ssh_endpoint = CliSshEndpoint(
            endpoint_id=endpoint.id,
            remote_host=endpoint.host,
            remote_port=endpoint.port,
            credential_ref=_text(endpoint.credential_ref_id, "credential_ref_id"),
            trust=trust,
            connect_timeout_seconds=timeout,
            login_timeout_seconds=timeout,
        )
        profile = DeviceCliProfile(
            profile_id=f"sftp:{endpoint.id}",
            prompt_pattern="[>#] ?$",
            command_timeout_seconds=timeout,
            read_timeout_seconds=timeout,
        )
        ssh_session = await CliSshSession.connect(
            ssh_endpoint,
            profile,
            _SftpCredentialResolver(self._vault),
        )
        try:
            client = await ssh_session.open_sftp_client()
            # SFTP servers aren't required to advertise a current directory.
            # Resolving "." gives us the authenticated user's real home/root on
            # OpenSSH, network appliances, and the local test server alike.
            home_path = _sftp_text(await client.realpath("."))
            record = _SftpSession(
                session_id=session_id,
                project_id=project_id,
                device=device,
                endpoint=endpoint,
                home_path=home_path,
                connected_at_ns=time.time_ns(),
                ssh_session=ssh_session,
                client=client,
            )
            directory = await self._browse_sftp_async(record, home_path)
            return record, directory
        except Exception:
            await ssh_session.close()
            raise

    async def _browse_sftp_async(
        self, record: _SftpSession, path: str
    ) -> dict[str, object]:
        requested = path.strip() or record.home_path
        canonical = _sftp_text(await record.client.realpath(requested))
        if not await record.client.isdir(canonical):
            raise WorkbenchServiceError(
                "SFTP_NOT_A_DIRECTORY", "선택한 원격 경로는 디렉터리가 아닙니다."
            )
        entries: list[dict[str, object]] = []
        async for entry in record.client.scandir(canonical):
            filename = _sftp_text(entry.filename)
            if filename in {".", ".."}:
                continue
            if len(entries) >= _MAX_SFTP_ENTRIES:
                raise WorkbenchServiceError(
                    "SFTP_DIRECTORY_LIMIT",
                    f"한 디렉터리에서 최대 {_MAX_SFTP_ENTRIES}개 항목만 표시할 수 있습니다.",
                )
            kind, is_directory = _sftp_entry_kind(entry.attrs)
            modified_at = (
                datetime.fromtimestamp(entry.attrs.mtime).astimezone().isoformat(timespec="seconds")
                if entry.attrs.mtime is not None
                else None
            )
            permissions = (
                stat.filemode(entry.attrs.permissions)
                if entry.attrs.permissions is not None
                else None
            )
            entries.append(
                {
                    "name": filename,
                    "path": _sftp_join(canonical, filename),
                    "kind": kind,
                    "is_directory": is_directory,
                    "size": None if is_directory else entry.attrs.size,
                    "modified_at": modified_at,
                    "permissions": permissions,
                    "owner": entry.attrs.owner,
                    "group": entry.attrs.group,
                }
            )
        entries.sort(
            key=lambda item: (
                not bool(item["is_directory"]),
                str(item["name"]).casefold(),
            )
        )
        parent = posixpath.dirname(canonical.rstrip("/")) or "/"
        return {
            "session_id": record.session_id,
            "path": canonical,
            "parent_path": parent,
            "home_path": record.home_path,
            "entry_count": len(entries),
            "entries": entries,
        }

    async def _upload_sftp_async(
        self,
        record: _SftpSession,
        sources: tuple[Path, ...],
        remote_directory: str,
        *,
        allow_overwrite: bool,
    ) -> dict[str, object]:
        canonical = _sftp_text(await record.client.realpath(_text(remote_directory, "remote")))
        if not await record.client.isdir(canonical):
            raise WorkbenchServiceError(
                "SFTP_NOT_A_DIRECTORY", "업로드 대상 원격 경로는 디렉터리가 아닙니다."
            )
        uploaded: list[dict[str, object]] = []
        for source in sources:
            remote_path = _sftp_join(canonical, source.name)
            if await record.client.exists(remote_path):
                if await record.client.isdir(remote_path):
                    raise WorkbenchServiceError(
                        "SFTP_DESTINATION_IS_DIRECTORY",
                        f"같은 이름의 원격 디렉터리가 있습니다: {source.name}",
                    )
                if not allow_overwrite:
                    raise WorkbenchServiceError(
                        "SFTP_OVERWRITE_APPROVAL_REQUIRED",
                        f"같은 이름의 원격 파일이 있습니다: {source.name}",
                    )
            await record.client.put(str(source), remote_path, preserve=True)
            uploaded.append(
                {"name": source.name, "remote_path": remote_path, "size": source.stat().st_size}
            )
        return {"remote_directory": canonical, "file_count": len(uploaded), "files": uploaded}

    async def _download_sftp_async(
        self, record: _SftpSession, remote_path: str, destination: Path
    ) -> dict[str, object]:
        canonical = _sftp_text(await record.client.realpath(_text(remote_path, "remote_path")))
        if await record.client.isdir(canonical):
            raise WorkbenchServiceError(
                "SFTP_DOWNLOAD_DIRECTORY_UNSUPPORTED",
                "현재 탐색기 다운로드는 파일 한 개를 선택해야 합니다.",
            )
        await record.client.get(canonical, str(destination), preserve=True)
        return {
            "remote_path": canonical,
            "local_path": str(destination),
            "size": destination.stat().st_size,
        }

    async def _create_sftp_directory_async(
        self, record: _SftpSession, parent_path: str, name: str
    ) -> dict[str, object]:
        parent = _sftp_text(await record.client.realpath(_text(parent_path, "parent_path")))
        if not await record.client.isdir(parent):
            raise WorkbenchServiceError(
                "SFTP_NOT_A_DIRECTORY", "새 폴더의 상위 원격 경로가 디렉터리가 아닙니다."
            )
        path = _sftp_join(parent, name)
        if await record.client.exists(path):
            raise WorkbenchServiceError(
                "SFTP_DIRECTORY_EXISTS", "같은 이름의 원격 항목이 이미 있습니다."
            )
        await record.client.mkdir(path)
        return {"path": path, "parent_path": parent, "name": name}

    async def _close_sftp_session(self, record: _SftpSession) -> None:
        try:
            record.client.exit()
            await record.client.wait_closed()
        finally:
            await record.ssh_session.close()

    def _sftp_session(self, session_id: str, *, remove: bool = False) -> _SftpSession:
        session_id = _text(session_id, "session_id")
        try:
            return (
                self._sftp_sessions.pop(session_id)
                if remove
                else self._sftp_sessions[session_id]
            )
        except KeyError as cause:
            raise WorkbenchServiceError(
                "SFTP_SESSION_NOT_FOUND", "실행 중인 SFTP 연결을 찾을 수 없습니다.", status=404
            ) from cause

    def _sftp_target(
        self, project_id: str, endpoint_id: str
    ) -> tuple[DeviceRecord, EndpointRecord, dict[str, Any]]:
        endpoint = self._inventory.get_endpoint(_text(endpoint_id, "endpoint_id"))
        if endpoint is None:
            raise WorkbenchServiceError(
                "ENDPOINT_NOT_FOUND", "선택한 SSH endpoint를 찾을 수 없습니다.", status=404
            )
        if endpoint.protocol.casefold() != "ssh":
            raise WorkbenchServiceError(
                "SFTP_ENDPOINT_PROTOCOL_INVALID", "SFTP에는 SSH endpoint가 필요합니다."
            )
        device = self._inventory.get_device(endpoint.device_id)
        if device is None or device.project_id != project_id:
            raise WorkbenchServiceError(
                "SFTP_ENDPOINT_PROJECT_MISMATCH",
                "선택한 SSH endpoint가 현재 프로젝트에 속하지 않습니다.",
            )
        if not endpoint.credential_ref_id:
            raise WorkbenchServiceError(
                "SFTP_CREDENTIAL_REQUIRED", "선택한 SSH endpoint에 자격 증명이 없습니다."
            )
        try:
            settings = json.loads(endpoint.trust_policy_json)
        except json.JSONDecodeError as cause:
            raise WorkbenchServiceError(
                "SFTP_TRUST_POLICY_INVALID", "SSH 서버 키 신뢰 정책을 읽을 수 없습니다."
            ) from cause
        if not isinstance(settings, dict) or settings.get("mode") != "pinned-sha256":
            raise WorkbenchServiceError(
                "SFTP_TRUST_POLICY_INVALID", "SFTP는 저장된 SHA-256 SSH 서버 키가 필요합니다."
            )
        return device, endpoint, settings

    def start_server(
        self,
        *,
        project_id: str,
        protocol: str,
        bind_host: str,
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
        bind_host = _file_transfer_target(bind_host)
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
                        host=bind_host,
                        port=port,
                        users=(user,),
                        cleartext_policy=FtpLegacyCleartextPolicy(
                            enabled=True,
                            expires_unix=int(time.time()) + 60 * 60,
                            approval_id=server_id,
                            reason="interactive Lab server",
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
                        host=bind_host,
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
        address = _file_transfer_target(host)
        if not 1 <= port <= 65535:
            raise WorkbenchServiceError(
                "FILE_TRANSFER_PORT_INVALID", "대상 포트가 올바르지 않습니다."
            )
        if not lab_opt_in:
            raise WorkbenchServiceError(
                "FILE_TRANSFER_LAB_OPT_IN_REQUIRED",
                "FTP/FTPS/TFTP 대상 파일 전송에는 Lab 대상 동의가 필요합니다.",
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
                            allow_overwrite,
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
        allow_overwrite: bool,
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
                directory_path = _ftp_remote_path(remote_path or "/")
                listed = await client.list(directory_path, data_mode=mode)
                listing = listed.data.decode("utf-8", errors="replace")
                result: dict[str, object] = {
                    "listing": listing,
                    "directory": _ftp_directory_json(listing, directory_path),
                    "ledger": _json_value(asdict(listed.ledger)),
                }
            elif operation == "download":
                destination = _path(local_path, "local_path")
                if destination.exists() and not allow_overwrite:
                    raise WorkbenchServiceError(
                        "FTP_LOCAL_OVERWRITE_APPROVAL_REQUIRED",
                        "같은 이름의 로컬 파일이 있습니다. 덮어쓰기를 승인하세요.",
                    )
                ledger = await client.download_file(
                    _ftp_remote_path(remote_path),
                    destination,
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
                source = _file(local_path, "upload source")
                destination = _ftp_remote_path(remote_path)
                parent = posixpath.dirname(destination) or "/"
                existing = await client.list(parent, data_mode=mode)
                directory = _ftp_directory_json(
                    existing.data.decode("utf-8", errors="replace"), parent
                )
                if any(
                    str(item.get("name", "")).casefold()
                    == posixpath.basename(destination).casefold()
                    for item in directory["entries"]
                ) and not allow_overwrite:
                    raise WorkbenchServiceError(
                        "FTP_OVERWRITE_APPROVAL_REQUIRED",
                        "같은 이름의 원격 파일이 있습니다. 덮어쓰기를 승인하세요.",
                    )
                ledger = await client.upload_file(
                    source,
                    destination,
                    transfer_mode=transfer,
                    data_mode=mode,
                    verify_redownload=verify_redownload,
                )
                result = {"ledger": _json_value(asdict(ledger))}
            elif operation == "mkdir":
                result = {
                    "reply": _json_value(
                        asdict(await client.make_directory(_ftp_remote_path(remote_path)))
                    )
                }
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
                local_host="0.0.0.0",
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
            self._async.submit(self._close_all())
        finally:
            self._servers.clear()
            self._sftp_sessions.clear()
            self._async.close()
            self._closed = True

    async def _close_all(self) -> None:
        for record in tuple(self._sftp_sessions.values()):
            await self._close_sftp_session(record)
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
        device_id: str | None = None,
        device_name: str = "local-file-transfer",
        endpoint_id: str | None = None,
    ) -> dict[str, object]:
        receipt_id = new_uuid7()
        metadata: dict[str, object] = {
            "schema_version": _RECEIPT_SCHEMA,
            "receipt_id": receipt_id,
            "project_id": project_id,
            "device_id": device_id,
            "device_name": device_name,
            "endpoint_id": endpoint_id,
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


def _sftp_target_json(device: DeviceRecord, endpoint: EndpointRecord) -> dict[str, object]:
    try:
        settings = json.loads(endpoint.trust_policy_json)
    except json.JSONDecodeError:
        settings = {}
    return {
        "device_id": device.id,
        "device_name": device.name,
        "endpoint_id": endpoint.id,
        "host": endpoint.host,
        "port": endpoint.port,
        "timeout_ms": endpoint.timeout_ms,
        "credential_ref_id": endpoint.credential_ref_id,
        "host_key_fingerprint": (
            settings.get("pinned_sha256") if isinstance(settings, dict) else None
        ),
        "host_key_saved": isinstance(settings, dict)
        and settings.get("mode") == "pinned-sha256"
        and bool(settings.get("pinned_sha256")),
    }


def _sftp_session_json(record: _SftpSession) -> dict[str, object]:
    evidence = record.ssh_session.evidence
    return {
        "session_id": record.session_id,
        "project_id": record.project_id,
        "device_id": record.device.id,
        "device_name": record.device.name,
        "endpoint_id": record.endpoint.id,
        "host": record.endpoint.host,
        "port": record.endpoint.port,
        "username": evidence.username,
        "home_path": record.home_path,
        "connected_at_ns": record.connected_at_ns,
        "state": "CONNECTED",
        "host_key_fingerprint": evidence.server_host_key_fingerprint,
        "host_key_type": evidence.server_host_key_type,
        "trust_mode": evidence.trust_mode.value,
        "send_cipher": evidence.send_cipher,
        "recv_cipher": evidence.recv_cipher,
    }


def _sftp_entry_kind(attrs: Any) -> tuple[str, bool]:
    file_type = attrs.type
    permissions = attrs.permissions
    if file_type == asyncssh.FILEXFER_TYPE_DIRECTORY or (
        file_type == asyncssh.FILEXFER_TYPE_UNKNOWN
        and permissions is not None
        and stat.S_ISDIR(permissions)
    ):
        return "directory", True
    if file_type == asyncssh.FILEXFER_TYPE_SYMLINK or (
        file_type == asyncssh.FILEXFER_TYPE_UNKNOWN
        and permissions is not None
        and stat.S_ISLNK(permissions)
    ):
        return "symlink", False
    return "file", False


def _sftp_upload_sources(values: tuple[str, ...]) -> tuple[tuple[Path, ...], int]:
    if not isinstance(values, tuple) or not values or len(values) > _MAX_SFTP_UPLOAD_FILES:
        raise WorkbenchServiceError(
            "SFTP_UPLOAD_SOURCE_INVALID",
            f"한 번에 1~{_MAX_SFTP_UPLOAD_FILES}개 파일을 선택할 수 있습니다.",
        )
    sources: list[Path] = []
    total = 0
    for value in values:
        path = Path(_text(value, "local_path")).expanduser().resolve()
        if not path.is_file():
            raise WorkbenchServiceError(
                "SFTP_UPLOAD_SOURCE_INVALID", f"업로드할 파일을 찾을 수 없습니다: {path.name}"
            )
        size = path.stat().st_size
        total += size
        if total > _MAX_SFTP_UPLOAD_BYTES:
            raise WorkbenchServiceError(
                "SFTP_UPLOAD_SIZE_LIMIT",
                f"한 번의 업로드는 최대 {_MAX_SFTP_UPLOAD_BYTES // (1024 * 1024)} MB입니다.",
            )
        sources.append(path)
    if len(set(sources)) != len(sources):
        raise WorkbenchServiceError(
            "SFTP_UPLOAD_SOURCE_INVALID", "같은 로컬 파일을 중복해서 선택할 수 없습니다."
        )
    return tuple(sources), total


def _sftp_download_destination(value: str, *, allow_overwrite: bool) -> Path:
    path = Path(_text(value, "local_path")).expanduser().resolve()
    if not path.parent.is_dir():
        raise WorkbenchServiceError(
            "SFTP_DOWNLOAD_DESTINATION_INVALID", "로컬 저장 폴더를 찾을 수 없습니다."
        )
    if path.exists() and (not path.is_file() or not allow_overwrite):
        raise WorkbenchServiceError(
            "SFTP_LOCAL_OVERWRITE_APPROVAL_REQUIRED",
            "같은 이름의 로컬 파일이 있습니다. 덮어쓰기를 승인하세요.",
        )
    return path


def _sftp_component(value: str) -> str:
    name = _text(value, "name")
    if (
        name in {".", ".."}
        or len(name) > 255
        or any(character in name for character in ("/", "\\", "\x00", "\r", "\n"))
    ):
        raise WorkbenchServiceError(
            "SFTP_DIRECTORY_NAME_INVALID", "새 폴더 이름은 경로 구분자 없는 한 항목이어야 합니다."
        )
    return name


def _sftp_join(parent: str, name: str) -> str:
    return posixpath.join(parent.rstrip("/") or "/", name)


def _sftp_text(value: object) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    if isinstance(value, str) and value:
        return value
    raise WorkbenchServiceError("SFTP_PATH_INVALID", "원격 경로 형식이 올바르지 않습니다.")


def _sftp_failure(cause: Exception, fallback_message: str) -> WorkbenchServiceError:
    if isinstance(cause, CliSshError):
        messages = {
            "CLI_SSH_HOST_KEY_REJECTED": "저장된 SSH 서버 키와 대상 장비의 키가 일치하지 않습니다.",
            "CLI_SSH_AUTH_FAILED": "SFTP 사용자 인증에 실패했습니다.",
            "CLI_SSH_SFTP_OPEN_FAILED": "대상 장비에서 SFTP subsystem을 열지 못했습니다.",
            "CLI_SSH_CONNECT_FAILED": "SSH 연결을 열지 못했습니다.",
        }
        return WorkbenchServiceError(
            cause.code,
            messages.get(cause.code, fallback_message),
            status=502,
        )
    if isinstance(cause, asyncssh.SFTPNoSuchFile):
        return WorkbenchServiceError(
            "SFTP_REMOTE_PATH_NOT_FOUND", "원격 파일 또는 폴더를 찾을 수 없습니다.", status=404
        )
    if isinstance(cause, asyncssh.SFTPPermissionDenied):
        return WorkbenchServiceError(
            "SFTP_PERMISSION_DENIED", "원격 경로에 대한 SFTP 권한이 없습니다.", status=403
        )
    if isinstance(cause, asyncssh.SFTPError):
        return WorkbenchServiceError("SFTP_OPERATION_FAILED", fallback_message, status=502)
    return WorkbenchServiceError("SFTP_OPERATION_FAILED", fallback_message, status=502)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _ftp_remote_path(value: str) -> str:
    raw = _text(value, "remote_path").replace("\\", "/")
    normalized = posixpath.normpath("/" + raw.lstrip("/"))
    return normalized if normalized.startswith("/") else f"/{normalized}"


def _ftp_directory_json(listing: str, path: str) -> dict[str, Any]:
    canonical = _ftp_remote_path(path)
    entries: list[dict[str, object]] = []
    for raw_line in listing.splitlines():
        line = raw_line.strip("\r\n")
        if not line:
            continue
        entry = _ftp_listing_entry(line, canonical)
        if entry is not None:
            entries.append(entry)
    entries.sort(
        key=lambda item: (
            not bool(item["is_directory"]),
            str(item["name"]).casefold(),
        )
    )
    return {
        "path": canonical,
        "parent_path": posixpath.dirname(canonical.rstrip("/")) or "/",
        "home_path": "/",
        "entry_count": len(entries),
        "entries": entries,
    }


def _ftp_listing_entry(line: str, parent: str) -> dict[str, object] | None:
    if _FTP_LISTING_NOISE.match(line.strip()):
        return None
    if ";" in line and " " in line:
        facts_text, name = line.split(" ", 1)
        facts = {
            key.casefold(): value
            for item in facts_text.split(";")
            if "=" in item
            for key, value in (item.split("=", 1),)
        }
        kind = facts.get("type", "file").casefold()
        if kind in {"cdir", "pdir"}:
            return None
        is_directory = kind == "dir"
        return _ftp_entry(
            parent,
            name,
            is_directory=is_directory,
            kind="directory" if is_directory else "file",
            size=None if is_directory else _optional_int(facts.get("size")),
            modified_at=facts.get("modify"),
            permissions=facts.get("unix.mode"),
        )
    unix = _FTP_UNIX_LISTING.match(line)
    if unix is not None:
        permissions = unix.group("permissions")
        is_directory = permissions.startswith("d")
        kind = "directory" if is_directory else "symlink" if permissions.startswith("l") else "file"
        name = unix.group("name")
        if kind == "symlink" and " -> " in name:
            name = name.split(" -> ", 1)[0]
        return _ftp_entry(
            parent,
            name,
            is_directory=is_directory,
            kind=kind,
            size=None if is_directory else int(unix.group("size")),
            modified_at=(
                f"{unix.group('month')} {unix.group('day')} {unix.group('clock')}"
            ),
            permissions=permissions,
        )
    dos = _FTP_DOS_LISTING.match(line)
    if dos is not None:
        marker = dos.group("size_or_dir")
        is_directory = marker.casefold() == "<dir>"
        name = dos.group("name").rstrip("/\\") if is_directory else dos.group("name")
        clock = re.sub(r"\s+", "", dos.group("clock")).upper()
        return _ftp_entry(
            parent,
            name,
            is_directory=is_directory,
            kind="directory" if is_directory else "file",
            size=None if is_directory else int(marker),
            modified_at=f"{dos.group('date')} {clock}",
            permissions=None,
        )
    return _ftp_entry(
        parent,
        line,
        is_directory=False,
        kind="file",
        size=None,
        modified_at=None,
        permissions=None,
    )


def _ftp_entry(
    parent: str,
    name: str,
    *,
    is_directory: bool,
    kind: str,
    size: int | None,
    modified_at: str | None,
    permissions: str | None,
) -> dict[str, object]:
    return {
        "name": name,
        "path": posixpath.join(parent.rstrip("/") or "/", name),
        "kind": kind,
        "is_directory": is_directory,
        "size": size,
        "modified_at": modified_at,
        "permissions": permissions,
    }


def _optional_int(value: str | None) -> int | None:
    try:
        return int(value) if value is not None else None
    except ValueError:
        return None


def _protocol(value: str, *, server: bool) -> str:
    selected = _text(value, "protocol").casefold()
    allowed = {"ftp", "tftp"} if server else {"ftp", "ftps-explicit", "tftp"}
    if selected not in allowed:
        raise WorkbenchServiceError(
            "FILE_TRANSFER_PROTOCOL_INVALID", "지원하지 않는 파일 전송 프로토콜입니다."
        )
    return selected


def _file_transfer_target(value: str) -> str:
    try:
        address = ipaddress.ip_address(_text(value, "host"))
    except ValueError as cause:
        raise WorkbenchServiceError(
            "FILE_TRANSFER_HOST_INVALID", "파일 전송 대상은 IPv4 주소여야 합니다."
        ) from cause
    if (
        not isinstance(address, ipaddress.IPv4Address)
        or address.is_unspecified
        or address.is_multicast
        or address == ipaddress.IPv4Address("255.255.255.255")
    ):
        raise WorkbenchServiceError(
            "FILE_TRANSFER_TARGET_INVALID",
            "파일 전송 대상은 루프백 또는 실제 Lab 장비의 단일 IPv4 주소여야 합니다.",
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
