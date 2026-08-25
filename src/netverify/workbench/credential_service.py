"""Product-facing management workflow for the CurrentUser DPAPI credential vault."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from netverify.security import (
    CredentialKind,
    InteractiveCredentialVault,
    InteractiveVaultError,
    SecretValue,
)
from netverify.storage import new_uuid7

from .netconf_service import WorkbenchServiceError

_SUPPORTED_KINDS = frozenset(
    {
        CredentialKind.CLI_PASSWORD,
        CredentialKind.FILE_TRANSFER_PASSWORD,
        CredentialKind.NETCONF_PASSWORD,
        CredentialKind.NETCONF_PRIVATE_KEY,
        CredentialKind.SNMP_COMMUNITY,
        CredentialKind.SNMP_USM,
        CredentialKind.RADIUS_SHARED_SECRET,
        CredentialKind.TACACS_SHARED_SECRET,
    }
)


class CredentialWorkbenchService:
    """Create, rotate, tombstone, and audit typed credentials without returning secrets."""

    def __init__(self, vault: InteractiveCredentialVault) -> None:
        if not isinstance(vault, InteractiveCredentialVault):
            raise TypeError("vault must be InteractiveCredentialVault")
        self._vault = vault

    def list_credentials(self) -> tuple[dict[str, object], ...]:
        return tuple(_metadata_payload(item) for item in self._vault.list_metadata())

    def create(self, payload: Mapping[str, Any]) -> dict[str, object]:
        # Keep the original local-API contract: callers that predate typed
        # credentials create a NETCONF password when kind is omitted.
        kind = _kind(payload.get("kind", CredentialKind.NETCONF_PASSWORD.value))
        label = _text(payload.get("label"), "label")
        public_fields, secret_values = _credential_material(kind, payload)
        credential_id = new_uuid7()
        secrets = {name: SecretValue(value) for name, value in secret_values.items()}
        try:
            metadata = self._vault.create(
                credential_id,
                kind=kind,
                label=label,
                public_fields=public_fields,
                secret_fields=secrets,
            )
        except InteractiveVaultError as cause:
            status = 409 if cause.code == "VAULT_VERSION_CONFLICT" else 400
            raise WorkbenchServiceError(cause.code, str(cause), status=status) from cause
        finally:
            for secret in secrets.values():
                secret.clear()
        return _metadata_payload(metadata)

    def rotate(
        self,
        credential_id: str,
        payload: Mapping[str, Any],
    ) -> dict[str, object]:
        credential_id = _text(credential_id, "credential_id")
        expected_version = _positive_integer(
            payload.get("expected_version"), "expected_version"
        )
        try:
            current = self._vault.get_metadata(credential_id)
        except InteractiveVaultError as cause:
            raise WorkbenchServiceError(cause.code, str(cause), status=404) from cause
        requested_kind = _kind(payload.get("kind"))
        if requested_kind is not current.kind:
            raise WorkbenchServiceError(
                "VAULT_KIND_IMMUTABLE",
                "자격 증명 교체 시 종류는 변경할 수 없습니다.",
            )
        label = _text(payload.get("label"), "label")
        public_fields, secret_values = _credential_material(requested_kind, payload)
        secrets = {name: SecretValue(value) for name, value in secret_values.items()}
        try:
            metadata = self._vault.rotate(
                credential_id,
                kind=requested_kind,
                label=label,
                public_fields=public_fields,
                secret_fields=secrets,
                expected_version=expected_version,
            )
        except InteractiveVaultError as cause:
            status = 409 if cause.code == "VAULT_VERSION_CONFLICT" else 400
            raise WorkbenchServiceError(cause.code, str(cause), status=status) from cause
        finally:
            for secret in secrets.values():
                secret.clear()
        return _metadata_payload(metadata)

    def delete(
        self,
        credential_id: str,
        *,
        expected_version: int,
        confirmed: bool,
    ) -> dict[str, object]:
        credential_id = _text(credential_id, "credential_id")
        expected_version = _positive_integer(expected_version, "expected_version")
        if confirmed is not True:
            raise WorkbenchServiceError(
                "VAULT_DELETE_CONFIRMATION_REQUIRED",
                "자격 증명을 폐기하려면 명시적인 확인이 필요합니다.",
            )
        try:
            current = self._vault.get_metadata(credential_id)
            if current.version != expected_version:
                raise WorkbenchServiceError(
                    "VAULT_VERSION_CONFLICT",
                    "자격 증명 버전이 변경되었습니다. 목록을 새로 고치십시오.",
                    status=409,
                )
            self._vault.delete(credential_id, expected_version=expected_version)
        except WorkbenchServiceError:
            raise
        except InteractiveVaultError as cause:
            status = 409 if cause.code == "VAULT_VERSION_CONFLICT" else 400
            raise WorkbenchServiceError(cause.code, str(cause), status=status) from cause
        return {
            "credential_id": credential_id,
            "deleted_version": expected_version + 1,
            "tombstoned": True,
            "secret_returned": False,
        }

    def list_access_audits(self, *, limit: int = 200) -> tuple[dict[str, object], ...]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise WorkbenchServiceError(
                "VAULT_AUDIT_LIMIT_INVALID",
                "접근 감사 조회 제한은 1~1000이어야 합니다.",
            )
        try:
            records = sorted(
                self._vault.list_access_audits(),
                key=lambda item: item.timestamp_ns,
                reverse=True,
            )
        except InteractiveVaultError as cause:
            raise WorkbenchServiceError(cause.code, str(cause), status=500) from cause
        return tuple(
            {
                "audit_id": item.audit_id,
                "credential_id": item.credential_id,
                "credential_version": item.credential_version,
                "actor_scope": "CURRENT_WINDOWS_USER",
                "purpose": item.purpose,
                "outcome": item.outcome,
                "reason_code": item.reason_code,
                "timestamp_ns": item.timestamp_ns,
            }
            for item in records[:limit]
        )


def _credential_material(
    kind: CredentialKind,
    payload: Mapping[str, Any],
) -> tuple[dict[str, str], dict[str, str]]:
    if kind in {
        CredentialKind.CLI_PASSWORD,
        CredentialKind.FILE_TRANSFER_PASSWORD,
        CredentialKind.NETCONF_PASSWORD,
    }:
        return (
            {"username": _text(payload.get("username"), "username")},
            {"password": _secret(payload.get("password"), "password")},
        )
    if kind is CredentialKind.NETCONF_PRIVATE_KEY:
        secrets = {
            "private_key": _secret(payload.get("private_key"), "private_key")
        }
        passphrase = payload.get("passphrase")
        if passphrase is not None and passphrase != "":
            secrets["passphrase"] = _secret(passphrase, "passphrase")
        return {"username": _text(payload.get("username"), "username")}, secrets
    if kind is CredentialKind.SNMP_COMMUNITY:
        community = _secret(payload.get("community"), "community")
        if len(community.encode("utf-8")) > 255:
            raise WorkbenchServiceError(
                "SNMP_COMMUNITY_INVALID", "SNMP community는 UTF-8 기준 255바이트 이하여야 합니다."
            )
        return {}, {"community": community}
    if kind is CredentialKind.SNMP_USM:
        user_name = _text(payload.get("user_name"), "user_name")
        auth = _secret(payload.get("auth_passphrase"), "auth_passphrase")
        privacy = _secret(payload.get("privacy_passphrase"), "privacy_passphrase")
        if not 1 <= len(user_name.encode("utf-8")) <= 32:
            raise WorkbenchServiceError(
                "SNMP_USM_USER_INVALID", "SNMPv3 USM 사용자 이름은 UTF-8 기준 1~32바이트여야 합니다."
            )
        if any(not 8 <= len(value.encode("utf-8")) <= 255 for value in (auth, privacy)):
            raise WorkbenchServiceError(
                "SNMP_USM_PASSPHRASE_INVALID",
                "SNMPv3 인증·암호화 암호는 UTF-8 기준 8~255바이트여야 합니다.",
            )
        return (
            {
                "user_name": user_name,
                "security_level": "authPriv",
                "auth_protocol": "HMAC-SHA-256-192",
                "privacy_protocol": "AES-128-CFB",
            },
            {"auth_passphrase": auth, "privacy_passphrase": privacy},
        )
    if kind in {
        CredentialKind.RADIUS_SHARED_SECRET,
        CredentialKind.TACACS_SHARED_SECRET,
    }:
        value = _secret(payload.get("shared_secret"), "shared_secret")
        if len(value.encode("utf-8")) > 255:
            raise WorkbenchServiceError(
                "SHARED_SECRET_INVALID", "공유 비밀은 UTF-8 기준 255바이트 이하여야 합니다."
            )
        return {}, {"shared_secret": value}
    raise WorkbenchServiceError(
        "VAULT_KIND_UNSUPPORTED",
        "현재 Workbench에서 사용할 수 없는 자격 증명 종류입니다.",
    )


def _metadata_payload(metadata: object) -> dict[str, object]:
    public_fields = dict(metadata.public_fields)  # type: ignore[attr-defined]
    return {
        "credential_id": metadata.credential_id,  # type: ignore[attr-defined]
        "kind": metadata.kind.value,  # type: ignore[attr-defined]
        "label": metadata.label,  # type: ignore[attr-defined]
        "version": metadata.version,  # type: ignore[attr-defined]
        "owner_scope": "CURRENT_WINDOWS_USER",
        "public_fields": public_fields,
        "username": public_fields.get("username", ""),
        "user_name": public_fields.get("user_name", ""),
        "secret_field_names": list(metadata.secret_field_names),  # type: ignore[attr-defined]
        "created_at_ns": metadata.created_at_ns,  # type: ignore[attr-defined]
        "updated_at_ns": metadata.updated_at_ns,  # type: ignore[attr-defined]
        "secret_returned": False,
    }


def _kind(value: object) -> CredentialKind:
    try:
        kind = CredentialKind(value)
    except (TypeError, ValueError) as cause:
        raise WorkbenchServiceError(
            "VAULT_KIND_INVALID", "자격 증명 종류가 올바르지 않습니다."
        ) from cause
    if kind not in _SUPPORTED_KINDS:
        raise WorkbenchServiceError(
            "VAULT_KIND_UNSUPPORTED",
            "현재 Workbench에서 사용할 수 없는 자격 증명 종류입니다.",
        )
    return kind


def _text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise WorkbenchServiceError(
            "VAULT_INPUT_INVALID", f"{label} 값이 필요합니다."
        )
    return value


def _secret(value: object, label: str) -> str:
    value = _text(value, label)
    if len(value.encode("utf-8")) > 4096:
        raise WorkbenchServiceError(
            "VAULT_SECRET_TOO_LARGE", f"{label} 값은 UTF-8 기준 4096바이트 이하여야 합니다."
        )
    return value


def _positive_integer(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise WorkbenchServiceError(
            "VAULT_INPUT_INVALID", f"{label} 값은 양의 정수여야 합니다."
        )
    return value
