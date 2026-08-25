"""Product-facing SSH and Telnet command workflow with protected evidence."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import ipaddress
import json
import os
import time
from dataclasses import asdict, dataclass
from enum import Enum
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from netverify.device_cli import (
    CliChannelMode,
    CliHostTrustError,
    CliHostTrustMode,
    CliHostTrustPolicy,
    CliPasswordCredential,
    CliSshEndpoint,
    CliSshJumpApproval,
    CliSshJumpError,
    CliSshJumpPolicy,
    CliSshSession,
    DeviceCliProfile,
    TelnetEndpoint,
    TelnetPasswordCredential,
    TelnetProfile,
    TelnetSession,
    approve_cli_ssh_jump,
    observe_cli_host_key,
    sign_telnet_legacy_policy,
)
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
from netverify.storage import DeviceRecord, EndpointRecord, new_uuid7

from .netconf_service import WorkbenchServiceError

_RECEIPT_SCHEMA = "netverify-cli-operation-receipt/v1"
_EVIDENCE_SCHEMA = "netverify-cli-operation-evidence/v1"
_MAX_COMMAND_BYTES = 4096
_MAX_RECEIPTS = 500
_OUTPUT_PREVIEW_CHARS = 64 * 1024
_JUMP_APPROVAL_SECONDS = 300
_JUMP_APPROVER = "interactive-workbench"


@dataclass(frozen=True, slots=True)
class _Target:
    project_id: str
    device: DeviceRecord
    endpoint: EndpointRecord
    settings: dict[str, Any]


class _CliReceiptStore:
    def __init__(self, root: Path) -> None:
        self._root = root.resolve()
        self._root.mkdir(parents=True, exist_ok=True)

    def save(self, receipt: dict[str, object]) -> None:
        receipt_id = _required_text(receipt.get("receipt_id"), "receipt_id")
        path = self._path(receipt_id)
        temporary = path.with_name(f"{path.name}.{os.getpid()}.partial")
        temporary.write_bytes(_canonical_json(receipt))
        os.replace(temporary, path)

    def get(self, receipt_id: str) -> dict[str, Any]:
        path = self._path(receipt_id)
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError as cause:
            raise WorkbenchServiceError(
                "CLI_RECEIPT_NOT_FOUND",
                "요청한 CLI 실행 기록을 찾을 수 없습니다.",
                status=404,
            ) from cause
        except (OSError, UnicodeError, json.JSONDecodeError) as cause:
            raise WorkbenchServiceError(
                "CLI_RECEIPT_INVALID",
                "CLI 실행 기록을 읽을 수 없습니다.",
                status=500,
            ) from cause
        if not isinstance(payload, dict) or payload.get("schema_version") != _RECEIPT_SCHEMA:
            raise WorkbenchServiceError(
                "CLI_RECEIPT_INVALID",
                "CLI 실행 기록 형식이 올바르지 않습니다.",
                status=500,
            )
        return payload

    def list(self, project_id: str | None = None) -> tuple[dict[str, Any], ...]:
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
        return tuple(records[:_MAX_RECEIPTS])

    def _path(self, receipt_id: str) -> Path:
        if not receipt_id or any(ch not in "0123456789abcdef-" for ch in receipt_id):
            raise WorkbenchServiceError(
                "CLI_RECEIPT_ID_INVALID",
                "CLI 실행 기록 식별자가 올바르지 않습니다.",
            )
        path = (self._root / f"{receipt_id}.json").resolve()
        if path.parent != self._root:
            raise WorkbenchServiceError(
                "CLI_RECEIPT_ID_INVALID",
                "CLI 실행 기록 경로가 올바르지 않습니다.",
            )
        return path


class _SshCredentialResolver:
    def __init__(self, vault: InteractiveCredentialVault) -> None:
        self._vault = vault

    async def resolve(self, credential_ref: str) -> CliPasswordCredential:
        resolved = self._vault.resolve(credential_ref, purpose=VaultAccessPurpose.CLI_AUTH)
        try:
            if resolved.metadata.kind is not CredentialKind.CLI_PASSWORD:
                raise WorkbenchServiceError(
                    "CLI_CREDENTIAL_KIND_INVALID",
                    "선택한 자격 증명은 CLI 비밀번호 형식이 아닙니다.",
                )
            username = _required_text(resolved.metadata.public_fields.get("username"), "username")
            password = resolved.take_secret("password")
            return CliPasswordCredential(username, password)
        finally:
            resolved.clear()


class _TelnetCredentialResolver:
    def __init__(self, vault: InteractiveCredentialVault) -> None:
        self._vault = vault

    async def resolve(self, credential_ref: str) -> TelnetPasswordCredential:
        resolved = self._vault.resolve(credential_ref, purpose=VaultAccessPurpose.CLI_AUTH)
        try:
            if resolved.metadata.kind is not CredentialKind.CLI_PASSWORD:
                raise WorkbenchServiceError(
                    "CLI_CREDENTIAL_KIND_INVALID",
                    "선택한 자격 증명은 CLI 비밀번호 형식이 아닙니다.",
                )
            username = _required_text(resolved.metadata.public_fields.get("username"), "username")
            password = resolved.take_secret("password")
            return TelnetPasswordCredential(username, password)
        finally:
            resolved.clear()


class CliWorkbenchService:
    """Connect implemented device CLI clients to the interactive workbench."""

    def __init__(
        self,
        inventory: ProjectDeviceService,
        vault: InteractiveCredentialVault,
        protection: EvidenceProtectionService,
        receipts_root: Path,
    ) -> None:
        if not isinstance(vault, InteractiveCredentialVault):
            raise TypeError("vault must be InteractiveCredentialVault")
        if not isinstance(protection, EvidenceProtectionService):
            raise TypeError("protection must be EvidenceProtectionService")
        self._inventory = inventory
        self._vault = vault
        self._protection = protection
        self._receipts = _CliReceiptStore(receipts_root)
        self._telnet_signer = Ed25519PrivateKey.generate()

    def create_password_credential(
        self,
        *,
        label: str,
        username: str,
        password: str,
    ) -> dict[str, object]:
        label = _required_text(label, "label")
        username = _required_text(username, "username")
        password = _required_text(password, "password")
        credential_id = new_uuid7()
        secret = SecretValue(password)
        try:
            metadata = self._vault.create(
                credential_id,
                kind=CredentialKind.CLI_PASSWORD,
                label=label,
                public_fields={"username": username},
                secret_fields={"password": secret},
            )
        finally:
            secret.clear()
        return {
            "credential_id": metadata.credential_id,
            "kind": metadata.kind.value,
            "label": metadata.label,
            "username": metadata.public_fields.get("username", ""),
            "version": metadata.version,
        }

    def list_targets(self, project_id: str) -> tuple[dict[str, object], ...]:
        project_id = _required_text(project_id, "project_id")
        inventory = self._inventory.get_project_inventory(project_id)
        if inventory is None:
            raise WorkbenchServiceError(
                "PROJECT_NOT_FOUND",
                "프로젝트를 찾을 수 없습니다.",
                status=404,
            )
        targets: list[dict[str, object]] = []
        for item in inventory.devices:
            for endpoint in item.endpoints:
                if endpoint.protocol.casefold() in {"ssh", "telnet"}:
                    targets.append(_target_json(item.device, endpoint))
        return tuple(targets)

    def observe_host_key(
        self,
        *,
        host: str,
        port: int,
        timeout_ms: int,
    ) -> dict[str, object]:
        host = _required_text(host, "host")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise WorkbenchServiceError(
                "CLI_SSH_ENDPOINT_INVALID",
                "SSH 포트가 올바르지 않습니다.",
            )
        if (
            isinstance(timeout_ms, bool)
            or not isinstance(timeout_ms, int)
            or not 100 <= timeout_ms <= 120_000
        ):
            raise WorkbenchServiceError(
                "CLI_SSH_TRUST_TIMEOUT_INVALID",
                "SSH 서버 키 확인 제한 시간이 올바르지 않습니다.",
            )
        try:
            observation = asyncio.run(
                observe_cli_host_key(
                    host,
                    port,
                    connect_timeout_seconds=timeout_ms / 1000,
                )
            )
        except CliHostTrustError as error:
            raise WorkbenchServiceError(
                error.code,
                "인증정보를 보내기 전에 SSH 서버 키를 확인하지 못했습니다.",
            ) from None
        return {
            "host": observation.remote_host,
            "port": observation.remote_port,
            "key_type": observation.key_type,
            "sha256_fingerprint": observation.sha256_fingerprint,
            "observed_at_ns": observation.observed_at_ns,
        }

    def execute(
        self,
        *,
        endpoint_id: str,
        command: str,
        channel_mode: str,
        telnet_lab_opt_in: bool,
        jump_endpoint_id: str | None = None,
        jump_approval_id: str | None = None,
        jump_approved_at_ns: int | None = None,
        jump_expires_at_ns: int | None = None,
        jump_approval_confirmed: bool = False,
    ) -> dict[str, object]:
        target = self._target(endpoint_id)
        command = _command(command)
        mode = channel_mode.strip().casefold()
        if mode not in {CliChannelMode.SHELL.value, CliChannelMode.EXEC.value}:
            raise WorkbenchServiceError(
                "CLI_CHANNEL_MODE_INVALID",
                "CLI 채널은 shell 또는 exec여야 합니다.",
            )
        if target.endpoint.protocol.casefold() == "telnet":
            if jump_endpoint_id:
                raise WorkbenchServiceError(
                    "CLI_SSH_JUMP_PROTOCOL_INVALID",
                    "SSH Jump 경로는 SSH 대상에만 사용할 수 있습니다.",
                )
            if telnet_lab_opt_in is not True:
                raise WorkbenchServiceError(
                    "TELNET_LAB_OPT_IN_REQUIRED",
                    "Telnet은 테스트 Lab 대상 확인이 필요합니다.",
                )
            mode = CliChannelMode.SHELL.value
        jump: _Target | None = None
        jump_policy: CliSshJumpPolicy | None = None
        if jump_endpoint_id:
            jump = self._target(jump_endpoint_id)
            jump_policy = self._approved_jump_policy(
                target,
                jump,
                approval_id=jump_approval_id,
                approved_at_ns=jump_approved_at_ns,
                expires_at_ns=jump_expires_at_ns,
                approval_confirmed=jump_approval_confirmed,
            )
        return asyncio.run(self._execute_async(target, command, mode, jump, jump_policy))

    def preflight_jump(
        self,
        *,
        target_endpoint_id: str,
        jump_endpoint_id: str,
    ) -> dict[str, object]:
        target = self._target(target_endpoint_id)
        jump = self._target(jump_endpoint_id)
        self._validate_jump_targets(target, jump)
        approval = approve_cli_ssh_jump(
            jump_endpoint_id=jump.endpoint.id,
            jump_host=jump.endpoint.host,
            jump_port=jump.endpoint.port,
            target_endpoint_id=target.endpoint.id,
            target_host=target.endpoint.host,
            target_port=target.endpoint.port,
            approved_by=_JUMP_APPROVER,
            validity_seconds=_JUMP_APPROVAL_SECONDS,
        )
        return {
            "route_kind": "one-hop",
            "hop_count": 1,
            "direct_fallback_allowed": False,
            "approval_id": approval.approval_id,
            "approved_at_ns": approval.approved_at_ns,
            "expires_at_ns": approval.expires_at_ns,
            "jump": _target_json(jump.device, jump.endpoint),
            "target": _target_json(target.device, target.endpoint),
        }

    def list_receipts(self, project_id: str | None = None) -> tuple[dict[str, Any], ...]:
        return self._receipts.list(project_id)

    def receipt_evidence(self, receipt_id: str) -> dict[str, Any]:
        receipt = self._receipts.get(receipt_id)
        artifact_id = receipt.get("artifact_id")
        if not isinstance(artifact_id, str) or not artifact_id:
            raise WorkbenchServiceError(
                "CLI_EVIDENCE_UNAVAILABLE",
                "이 실행 기록에는 보호된 증적이 없습니다.",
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
                "CLI_EVIDENCE_INVALID",
                "보호된 CLI 증적 형식이 올바르지 않습니다.",
                status=500,
            ) from cause
        if not isinstance(payload, dict):
            raise WorkbenchServiceError(
                "CLI_EVIDENCE_INVALID",
                "보호된 CLI 증적 형식이 올바르지 않습니다.",
                status=500,
            )
        return payload

    async def _execute_async(
        self,
        target: _Target,
        command: str,
        mode: str,
        jump: _Target | None = None,
        jump_policy: CliSshJumpPolicy | None = None,
    ) -> dict[str, object]:
        started = time.time_ns()
        output = ""
        evidence: dict[str, object] = {}
        transcript: dict[str, object] = {}
        error_code: str | None = None
        error_message: str | None = None
        try:
            if target.endpoint.protocol.casefold() == "ssh":
                output, evidence, transcript = await self._execute_ssh(
                    target,
                    command,
                    mode,
                    jump=jump,
                    jump_policy=jump_policy,
                )
            else:
                output, evidence, transcript = await self._execute_telnet(target, command)
            status = "PASSED"
        except Exception as error:
            status = "FAILED"
            error_code = str(getattr(error, "code", type(error).__name__))
            error_message = str(error) or "CLI 명령 실행에 실패했습니다."
        ended = time.time_ns()
        return self._finalize(
            target,
            command=command,
            mode=mode,
            status=status,
            output=output,
            started_at_ns=started,
            ended_at_ns=ended,
            error_code=error_code,
            error_message=error_message,
            protocol_evidence=evidence,
            transcript=transcript,
        )

    async def _execute_ssh(
        self,
        target: _Target,
        command: str,
        mode: str,
        *,
        jump: _Target | None = None,
        jump_policy: CliSshJumpPolicy | None = None,
    ) -> tuple[str, dict[str, object], dict[str, object]]:
        settings = target.settings
        timeout = max(1.0, target.endpoint.timeout_ms / 1000)
        trust = CliHostTrustPolicy(
            policy_id=f"interactive:{target.endpoint.id}",
            mode=CliHostTrustMode.PINNED_SHA256,
            pinned_sha256=_required_text(settings.get("pinned_sha256"), "pinned_sha256"),
        )
        profile = DeviceCliProfile(
            profile_id=f"interactive:{target.endpoint.id}",
            prompt_pattern=_required_text(settings.get("prompt_pattern"), "prompt_pattern"),
            encoding=_encoding(settings),
            command_timeout_seconds=timeout,
            read_timeout_seconds=timeout,
            shell_open_timeout_seconds=timeout,
        )
        endpoint = CliSshEndpoint(
            endpoint_id=target.endpoint.id,
            remote_host=target.endpoint.host,
            remote_port=target.endpoint.port,
            credential_ref=_required_text(target.endpoint.credential_ref_id, "credential_ref_id"),
            trust=trust,
            connect_timeout_seconds=timeout,
            login_timeout_seconds=timeout,
        )
        if jump is None:
            session = await CliSshSession.connect(
                endpoint,
                profile,
                _SshCredentialResolver(self._vault),
            )
        else:
            if jump_policy is None:
                raise WorkbenchServiceError(
                    "CLI_SSH_JUMP_APPROVAL_REQUIRED",
                    "SSH Jump 실행에는 유효한 사전 승인이 필요합니다.",
                )
            jump_settings = jump.settings
            jump_timeout = max(1.0, jump.endpoint.timeout_ms / 1000)
            jump_endpoint = CliSshEndpoint(
                endpoint_id=jump.endpoint.id,
                remote_host=jump.endpoint.host,
                remote_port=jump.endpoint.port,
                credential_ref=_required_text(
                    jump.endpoint.credential_ref_id, "jump_credential_ref_id"
                ),
                trust=CliHostTrustPolicy(
                    policy_id=f"interactive:{jump.endpoint.id}",
                    mode=CliHostTrustMode.PINNED_SHA256,
                    pinned_sha256=_required_text(
                        jump_settings.get("pinned_sha256"), "jump_pinned_sha256"
                    ),
                ),
                connect_timeout_seconds=jump_timeout,
                login_timeout_seconds=jump_timeout,
            )
            session = await CliSshSession.connect_via_jump(
                endpoint,
                profile,
                _SshCredentialResolver(self._vault),
                jump_endpoint=jump_endpoint,
                jump_credential_resolver=_SshCredentialResolver(self._vault),
                jump_policy=jump_policy,
            )
        try:
            if mode == CliChannelMode.EXEC.value:
                result = await session.execute_exec(command)
            else:
                await session.open_shell()
                result = await session.execute_shell(command)
            return (
                result.normalized_output,
                _jsonable(asdict(session.evidence)),
                _ssh_transcript_json(session.transcript),
            )
        finally:
            await session.close()

    def _approved_jump_policy(
        self,
        target: _Target,
        jump: _Target,
        *,
        approval_id: str | None,
        approved_at_ns: int | None,
        expires_at_ns: int | None,
        approval_confirmed: bool,
    ) -> CliSshJumpPolicy:
        self._validate_jump_targets(target, jump)
        if approval_confirmed is not True:
            raise WorkbenchServiceError(
                "CLI_SSH_JUMP_APPROVAL_REQUIRED",
                "SSH Jump 경로의 명시적 실행 승인이 필요합니다.",
            )
        if (
            not isinstance(approval_id, str)
            or not isinstance(approved_at_ns, int)
            or isinstance(approved_at_ns, bool)
            or not isinstance(expires_at_ns, int)
            or isinstance(expires_at_ns, bool)
        ):
            raise WorkbenchServiceError(
                "CLI_SSH_JUMP_APPROVAL_INVALID",
                "SSH Jump 사전 승인 정보가 올바르지 않습니다.",
            )
        try:
            approval = CliSshJumpApproval(
                approval_id=approval_id,
                jump_endpoint_id=jump.endpoint.id,
                jump_host=jump.endpoint.host,
                jump_port=jump.endpoint.port,
                target_endpoint_id=target.endpoint.id,
                target_host=target.endpoint.host,
                target_port=target.endpoint.port,
                approved_by=_JUMP_APPROVER,
                approved_at_ns=approved_at_ns,
                expires_at_ns=expires_at_ns,
            )
            return CliSshJumpPolicy(
                policy_id=f"interactive-one-hop:{approval.approval_id}",
                version=1,
                approval=approval,
            )
        except CliSshJumpError as error:
            raise WorkbenchServiceError(error.code, str(error)) from None

    @staticmethod
    def _validate_jump_targets(target: _Target, jump: _Target) -> None:
        if target.endpoint.protocol.casefold() != "ssh" or jump.endpoint.protocol.casefold() != "ssh":
            raise WorkbenchServiceError(
                "CLI_SSH_JUMP_PROTOCOL_INVALID",
                "SSH Jump와 최종 대상은 모두 SSH endpoint여야 합니다.",
            )
        if target.project_id != jump.project_id:
            raise WorkbenchServiceError(
                "CLI_SSH_JUMP_PROJECT_MISMATCH",
                "SSH Jump와 최종 대상은 같은 프로젝트에 있어야 합니다.",
            )
        if target.endpoint.id == jump.endpoint.id:
            raise WorkbenchServiceError(
                "CLI_SSH_JUMP_ENDPOINT_CONFLICT",
                "SSH Jump와 최종 대상은 서로 다른 endpoint여야 합니다.",
            )

    async def _execute_telnet(
        self,
        target: _Target,
        command: str,
    ) -> tuple[str, dict[str, object], dict[str, object]]:
        address = ipaddress.ip_address(target.endpoint.host)
        cidr = f"{address}/{address.max_prefixlen}"
        settings = target.settings
        policy_id = f"interactive-telnet:{target.endpoint.id}"
        secret_policy_id = "interactive-cli-password/v1"
        timeout = max(1.0, target.endpoint.timeout_ms / 1000)
        profile = TelnetProfile(
            profile_id=f"interactive:{target.endpoint.id}",
            legacy_policy_id=policy_id,
            secret_policy_id=secret_policy_id,
            lab_target_cidrs=(cidr,),
            explicit_opt_in=True,
            prompt_pattern=_required_text(settings.get("prompt_pattern"), "prompt_pattern"),
            username_prompt_pattern=_optional_text(settings.get("username_prompt_pattern")),
            password_prompt_pattern=_required_text(
                settings.get("password_prompt_pattern", "Password: ?$"),
                "password_prompt_pattern",
            ),
            encoding=_encoding(settings),
            connect_timeout_seconds=timeout,
            read_timeout_seconds=timeout,
            prompt_timeout_seconds=timeout,
            max_reconnects=0,
        )
        endpoint = TelnetEndpoint(
            endpoint_id=target.endpoint.id,
            remote_host=target.endpoint.host,
            remote_port=target.endpoint.port,
            credential_ref=_required_text(target.endpoint.credential_ref_id, "credential_ref_id"),
        )
        now = time.time_ns()
        policy = sign_telnet_legacy_policy(
            policy_id=policy_id,
            allowed_cidrs=(cidr,),
            allowed_endpoint_ids=(endpoint.endpoint_id,),
            allowed_ports=(endpoint.remote_port,),
            secret_policy_id=secret_policy_id,
            lease_id=f"interactive:{new_uuid7()}",
            issued_at_ns=now - 1_000_000_000,
            expires_at_ns=now + 300_000_000_000,
            max_connections=1,
            private_key=self._telnet_signer,
        )
        session = await TelnetSession.connect(
            endpoint,
            profile,
            _TelnetCredentialResolver(self._vault),
            legacy_policy=policy,
            policy_public_key=self._telnet_signer.public_key(),
        )
        try:
            result = await session.execute(command)
            return (
                result.normalized_output,
                _jsonable(asdict(session.evidence)),
                _telnet_transcript_json(session.transcript),
            )
        finally:
            await session.close()

    def _target(self, endpoint_id: str) -> _Target:
        endpoint_id = _required_text(endpoint_id, "endpoint_id")
        endpoint = self._inventory.get_endpoint(endpoint_id)
        if endpoint is None:
            raise WorkbenchServiceError(
                "ENDPOINT_NOT_FOUND",
                "CLI endpoint를 찾을 수 없습니다.",
                status=404,
            )
        if endpoint.protocol.casefold() not in {"ssh", "telnet"}:
            raise WorkbenchServiceError(
                "ENDPOINT_PROTOCOL_INVALID",
                "선택한 endpoint는 SSH/Telnet CLI가 아닙니다.",
            )
        device = self._inventory.get_device(endpoint.device_id)
        if device is None:
            raise WorkbenchServiceError(
                "DEVICE_NOT_FOUND",
                "CLI 대상 장비를 찾을 수 없습니다.",
                status=404,
            )
        try:
            settings = json.loads(endpoint.trust_policy_json)
        except json.JSONDecodeError as cause:
            raise WorkbenchServiceError(
                "CLI_SETTINGS_INVALID",
                "CLI 대상 설정을 읽을 수 없습니다.",
            ) from cause
        if not isinstance(settings, dict):
            raise WorkbenchServiceError(
                "CLI_SETTINGS_INVALID",
                "CLI 대상 설정 형식이 올바르지 않습니다.",
            )
        return _Target(device.project_id, device, endpoint, settings)

    def _finalize(
        self,
        target: _Target,
        *,
        command: str,
        mode: str,
        status: str,
        output: str,
        started_at_ns: int,
        ended_at_ns: int,
        error_code: str | None,
        error_message: str | None,
        protocol_evidence: dict[str, object],
        transcript: dict[str, object],
    ) -> dict[str, object]:
        receipt_id = new_uuid7()
        protocol = target.endpoint.protocol.casefold()
        metadata: dict[str, object] = {
            "schema_version": _RECEIPT_SCHEMA,
            "receipt_id": receipt_id,
            "project_id": target.project_id,
            "device_id": target.device.id,
            "device_name": target.device.name,
            "endpoint_id": target.endpoint.id,
            "endpoint": f"{target.endpoint.host}:{target.endpoint.port}",
            "protocol": protocol,
            "operation": f"{protocol}-{mode}",
            "status": status,
            "started_at_ns": started_at_ns,
            "ended_at_ns": ended_at_ns,
            "duration_ms": round((ended_at_ns - started_at_ns) / 1_000_000, 3),
            "command_sha256": hashlib.sha256(command.encode("utf-8")).hexdigest(),
            "output_sha256": hashlib.sha256(output.encode("utf-8")).hexdigest() if output else None,
            "error_code": error_code,
            "error_message": error_message,
        }
        artifact_id = new_uuid7()
        secret_payload = {
            "receipt": metadata,
            "command": command,
            "normalized_output": output,
            "protocol_evidence": protocol_evidence,
            "transcript": transcript,
        }
        try:
            self._protection.protect(
                _canonical_json(secret_payload),
                project_id=target.project_id,
                artifact_id=artifact_id,
                schema_version=_EVIDENCE_SCHEMA,
                provenance_hash=hashlib.sha256(_canonical_json(metadata)).hexdigest(),
            )
        except Exception:
            artifact_id = ""
            if metadata["status"] == "PASSED":
                metadata["status"] = "INCONCLUSIVE"
            metadata["error_code"] = "CLI_EVIDENCE_COMMIT_FAILED"
            metadata["error_message"] = "CLI 실행은 끝났지만 보호된 증적 저장에 실패했습니다."
        metadata["artifact_id"] = artifact_id or None
        self._receipts.save(metadata)
        return {
            **metadata,
            "normalized_output": output[:_OUTPUT_PREVIEW_CHARS],
            "protocol_evidence": protocol_evidence,
        }


def _target_json(device: DeviceRecord, endpoint: EndpointRecord) -> dict[str, object]:
    try:
        settings = json.loads(endpoint.trust_policy_json)
    except json.JSONDecodeError:
        settings = {}
    return {
        "device_id": device.id,
        "device_name": device.name,
        "endpoint_id": endpoint.id,
        "protocol": endpoint.protocol.casefold(),
        "host": endpoint.host,
        "port": endpoint.port,
        "timeout_ms": endpoint.timeout_ms,
        "credential_ref_id": endpoint.credential_ref_id,
        "settings": settings,
    }


def _ssh_transcript_json(transcript: object) -> dict[str, object]:
    data: Any = transcript
    return {
        "endpoint_id": data.endpoint_id,
        "profile_id": data.profile_id,
        "normalized_output": data.normalized_output,
        "raw_sha256": data.raw_sha256,
        "raw_ansi_stream_b64": base64.b64encode(data.raw_ansi_stream).decode("ascii"),
        "omitted_secret_input_count": data.omitted_secret_input_count,
        "route_kind": _jsonable(data.route_kind),
        "jump_endpoint_id": data.jump_endpoint_id,
        "jump_event_count": data.jump_event_count,
        "events": [_jsonable(asdict(event)) for event in data.events],
    }


def _telnet_transcript_json(transcript: object) -> dict[str, object]:
    data: Any = transcript
    return {
        "endpoint_id": data.endpoint_id,
        "profile_id": data.profile_id,
        "normalized_output": data.normalized_output,
        "raw_wire_sha256": data.raw_wire_sha256,
        "command_history": list(data.command_history),
        "omitted_secret_input_count": data.omitted_secret_input_count,
        "events": [_jsonable(asdict(event)) for event in data.events],
    }


def _jsonable(value: Any) -> Any:
    if isinstance(value, bytes):
        return {"base64": base64.b64encode(value).decode("ascii")}
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [_jsonable(item) for item in value]
    return value


def _encoding(settings: dict[str, Any]) -> str:
    value = settings.get("encoding", "utf-8")
    return _required_text(value, "encoding")


def _optional_text(value: object) -> str | None:
    if value is None:
        return None
    return _required_text(value, "text")


def _command(value: object) -> str:
    command = _required_text(value, "command")
    if "\r" in command or "\n" in command or "\x00" in command:
        raise WorkbenchServiceError("CLI_COMMAND_INVALID", "CLI 명령은 한 줄이어야 합니다.")
    if len(command.encode("utf-8")) > _MAX_COMMAND_BYTES:
        raise WorkbenchServiceError("CLI_COMMAND_TOO_LARGE", "CLI 명령이 허용 크기를 초과했습니다.")
    return command


def _required_text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise WorkbenchServiceError("CLI_INPUT_INVALID", f"{label} 값이 올바르지 않습니다.")
    return value


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
