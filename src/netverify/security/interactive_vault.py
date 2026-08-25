"""Windows interactive-user credential vault backed by DPAPI CurrentUser."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from types import MappingProxyType

from .dpapi import (
    DpapiError,
    WrappedSecret,
    current_user_sid,
    protect_secret_current_user,
    unprotect_secret_current_user,
)
from .redaction import SecretValue

_SCHEMA_VERSION = "interactive-credential/v1"
_VAULT_SCHEMA_VERSION = "interactive-vault/v1"
_MAX_TEXT_BYTES = 4096
_MAX_CREDENTIALS = 100_000


class InteractiveVaultError(RuntimeError):
    """Stable vault-boundary error which contains no credential material."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


class CredentialKind(str, Enum):
    CLI_PASSWORD = "CLI_PASSWORD"
    FILE_TRANSFER_PASSWORD = "FILE_TRANSFER_PASSWORD"
    NETCONF_PASSWORD = "NETCONF_PASSWORD"
    NETCONF_PRIVATE_KEY = "NETCONF_PRIVATE_KEY"
    SNMP_COMMUNITY = "SNMP_COMMUNITY"
    SNMP_USM = "SNMP_USM"
    RADIUS_SHARED_SECRET = "RADIUS_SHARED_SECRET"
    TACACS_SHARED_SECRET = "TACACS_SHARED_SECRET"
    API_TOKEN = "API_TOKEN"


class VaultAccessPurpose(str, Enum):
    CLI_AUTH = "CLI_AUTH"
    FILE_TRANSFER_AUTH = "FILE_TRANSFER_AUTH"
    NETCONF_AUTH = "NETCONF_AUTH"
    SNMP_AUTH = "SNMP_AUTH"
    RADIUS_AUTH = "RADIUS_AUTH"
    TACACS_AUTH = "TACACS_AUTH"
    API_AUTH = "API_AUTH"
    SECRET_VIEW = "SECRET_VIEW"


_FIELD_CONTRACTS: dict[
    CredentialKind,
    tuple[frozenset[str], tuple[frozenset[str], ...], frozenset[VaultAccessPurpose]],
] = {
    CredentialKind.CLI_PASSWORD: (
        frozenset({"username"}),
        (frozenset({"password"}),),
        frozenset({VaultAccessPurpose.CLI_AUTH, VaultAccessPurpose.SECRET_VIEW}),
    ),
    CredentialKind.FILE_TRANSFER_PASSWORD: (
        frozenset({"username"}),
        (frozenset({"password"}),),
        frozenset({VaultAccessPurpose.FILE_TRANSFER_AUTH, VaultAccessPurpose.SECRET_VIEW}),
    ),
    CredentialKind.NETCONF_PASSWORD: (
        frozenset({"username"}),
        (frozenset({"password"}),),
        frozenset({VaultAccessPurpose.NETCONF_AUTH, VaultAccessPurpose.SECRET_VIEW}),
    ),
    CredentialKind.NETCONF_PRIVATE_KEY: (
        frozenset({"username"}),
        (frozenset({"private_key"}), frozenset({"private_key", "passphrase"})),
        frozenset({VaultAccessPurpose.NETCONF_AUTH, VaultAccessPurpose.SECRET_VIEW}),
    ),
    CredentialKind.SNMP_COMMUNITY: (
        frozenset(),
        (frozenset({"community"}),),
        frozenset({VaultAccessPurpose.SNMP_AUTH, VaultAccessPurpose.SECRET_VIEW}),
    ),
    CredentialKind.SNMP_USM: (
        frozenset({"user_name", "security_level", "auth_protocol", "privacy_protocol"}),
        (frozenset({"auth_passphrase", "privacy_passphrase"}),),
        frozenset({VaultAccessPurpose.SNMP_AUTH, VaultAccessPurpose.SECRET_VIEW}),
    ),
    CredentialKind.RADIUS_SHARED_SECRET: (
        frozenset(),
        (frozenset({"shared_secret"}),),
        frozenset({VaultAccessPurpose.RADIUS_AUTH, VaultAccessPurpose.SECRET_VIEW}),
    ),
    CredentialKind.TACACS_SHARED_SECRET: (
        frozenset(),
        (frozenset({"shared_secret"}),),
        frozenset({VaultAccessPurpose.TACACS_AUTH, VaultAccessPurpose.SECRET_VIEW}),
    ),
    CredentialKind.API_TOKEN: (
        frozenset(),
        (frozenset({"token"}),),
        frozenset({VaultAccessPurpose.API_AUTH, VaultAccessPurpose.SECRET_VIEW}),
    ),
}


@dataclass(frozen=True, slots=True)
class VaultCredentialMetadata:
    credential_id: str
    kind: CredentialKind
    label: str
    version: int
    owner_sid: str
    public_fields: Mapping[str, str]
    secret_field_names: tuple[str, ...]
    created_at_ns: int
    updated_at_ns: int

    def __post_init__(self) -> None:
        _required_text(self.credential_id, "credential_id")
        _required_text(self.label, "label")
        _required_text(self.owner_sid, "owner_sid")
        if not isinstance(self.kind, CredentialKind):
            raise TypeError("kind must be CredentialKind")
        _positive_int(self.version, "version")
        _non_negative_int(self.created_at_ns, "created_at_ns")
        _non_negative_int(self.updated_at_ns, "updated_at_ns")
        if self.updated_at_ns < self.created_at_ns:
            raise ValueError("updated_at_ns cannot precede created_at_ns")
        public = _public_fields(self.public_fields)
        secret_names = tuple(sorted(self.secret_field_names))
        _validate_field_contract(self.kind, set(public), set(secret_names))
        object.__setattr__(self, "public_fields", MappingProxyType(public))
        object.__setattr__(self, "secret_field_names", secret_names)


@dataclass(slots=True)
class ResolvedVaultCredential:
    metadata: VaultCredentialMetadata
    _secrets: dict[str, SecretValue]

    def __repr__(self) -> str:
        return (
            "ResolvedVaultCredential(credential_id="
            f"{self.metadata.credential_id!r}, kind={self.metadata.kind.value!r}, "
            "secrets=<redacted>)"
        )

    def take_secret(self, field_name: str) -> SecretValue:
        """Transfer ownership of one secret to a protocol adapter."""

        try:
            return self._secrets.pop(field_name)
        except KeyError as cause:
            raise InteractiveVaultError(
                "VAULT_SECRET_FIELD_MISSING",
                "the requested credential field is unavailable",
            ) from cause

    def clear(self) -> None:
        for secret in self._secrets.values():
            secret.clear()
        self._secrets.clear()


@dataclass(frozen=True, slots=True)
class VaultAccessAudit:
    audit_id: str
    credential_id: str
    credential_version: int | None
    actor_sid: str
    purpose: str
    outcome: str
    reason_code: str
    timestamp_ns: int

    def to_dict(self) -> dict[str, object]:
        return {
            "actor_sid": self.actor_sid,
            "audit_id": self.audit_id,
            "credential_id": self.credential_id,
            "credential_version": self.credential_version,
            "outcome": self.outcome,
            "purpose": self.purpose,
            "reason_code": self.reason_code,
            "timestamp_ns": self.timestamp_ns,
        }


@dataclass(frozen=True, slots=True)
class _StoredCredential:
    metadata: VaultCredentialMetadata
    protected_fields: Mapping[str, WrappedSecret]
    deleted: bool


class InteractiveCredentialVault:
    """Versioned credential vault owned by one effective Windows user SID."""

    def __init__(
        self,
        root: Path | str,
        *,
        vault_id: str = "default",
        identity_provider: Callable[[], str] = current_user_sid,
        id_factory: Callable[[], str] = lambda: secrets.token_hex(16),
        clock_ns: Callable[[], int] = time.time_ns,
    ) -> None:
        _required_text(vault_id, "vault_id")
        if not callable(identity_provider) or not callable(id_factory) or not callable(clock_ns):
            raise TypeError("vault providers must be callable")
        self._root = _secure_root(root)
        self._credential_root = _child_directory(self._root, "credentials")
        self._audit_root = _child_directory(self._root, "audit")
        self._vault_id = vault_id
        self._identity_provider = identity_provider
        self._id_factory = id_factory
        self._clock_ns = clock_ns
        self._owner_sid = _required_text(identity_provider(), "effective user SID")
        self._load_or_create_header()

    @property
    def owner_sid(self) -> str:
        return self._owner_sid

    @property
    def vault_id(self) -> str:
        return self._vault_id

    def create(
        self,
        credential_id: str,
        *,
        kind: CredentialKind,
        label: str,
        public_fields: Mapping[str, str],
        secret_fields: Mapping[str, SecretValue],
    ) -> VaultCredentialMetadata:
        """Create version 1 and consume all supplied SecretValue instances."""

        return self._write_version(
            credential_id,
            kind=kind,
            label=label,
            public_fields=public_fields,
            secret_fields=secret_fields,
            expected_version=None,
        )

    def rotate(
        self,
        credential_id: str,
        *,
        kind: CredentialKind,
        label: str,
        public_fields: Mapping[str, str],
        secret_fields: Mapping[str, SecretValue],
        expected_version: int,
    ) -> VaultCredentialMetadata:
        """Append one CAS-bound credential version and consume supplied secrets."""

        _positive_int(expected_version, "expected_version")
        return self._write_version(
            credential_id,
            kind=kind,
            label=label,
            public_fields=public_fields,
            secret_fields=secret_fields,
            expected_version=expected_version,
        )

    def delete(self, credential_id: str, *, expected_version: int) -> None:
        """Append a tombstone; previous protected versions remain non-current."""

        self._require_current_identity()
        _required_text(credential_id, "credential_id")
        _positive_int(expected_version, "expected_version")
        current = self._load_latest(credential_id, include_deleted=True)
        if current.deleted:
            raise InteractiveVaultError("VAULT_CREDENTIAL_NOT_FOUND", "credential is unavailable")
        if current.metadata.version != expected_version:
            raise InteractiveVaultError(
                "VAULT_VERSION_CONFLICT",
                "credential version does not match",
            )
        record = {
            "created_at_ns": current.metadata.created_at_ns,
            "credential_id": credential_id,
            "deleted": True,
            "kind": current.metadata.kind.value,
            "label": current.metadata.label,
            "owner_sid": self._owner_sid,
            "protected_fields": {},
            "public_fields": dict(current.metadata.public_fields),
            "schema_version": _SCHEMA_VERSION,
            "updated_at_ns": self._clock_ns(),
            "vault_id": self._vault_id,
            "version": expected_version + 1,
        }
        self._commit_record(credential_id, expected_version + 1, record)

    def get_metadata(self, credential_id: str) -> VaultCredentialMetadata:
        self._require_current_identity()
        current = self._load_latest(credential_id, include_deleted=False)
        return current.metadata

    def list_metadata(self) -> tuple[VaultCredentialMetadata, ...]:
        self._require_current_identity()
        results: list[VaultCredentialMetadata] = []
        directories = sorted(path for path in self._credential_root.iterdir() if path.is_dir())
        if len(directories) > _MAX_CREDENTIALS:
            raise InteractiveVaultError("VAULT_LIMIT_EXCEEDED", "credential count exceeds limit")
        for directory in directories:
            current = self._load_latest_from_directory(directory)
            if directory.name != _name_hash(current.metadata.credential_id):
                raise InteractiveVaultError(
                    "VAULT_RECORD_INVALID",
                    "credential directory identity does not match",
                )
            if not current.deleted:
                results.append(current.metadata)
        return tuple(sorted(results, key=lambda item: item.credential_id))

    def resolve(
        self,
        credential_id: str,
        *,
        purpose: VaultAccessPurpose,
    ) -> ResolvedVaultCredential:
        """Resolve typed secrets after SID, purpose, context and audit checks."""

        _required_text(credential_id, "credential_id")
        if not isinstance(purpose, VaultAccessPurpose):
            raise TypeError("purpose must be VaultAccessPurpose")
        current: _StoredCredential | None = None
        resolved: ResolvedVaultCredential | None = None
        try:
            self._require_current_identity()
            current = self._load_latest(credential_id, include_deleted=False)
            allowed_purposes = _FIELD_CONTRACTS[current.metadata.kind][2]
            if purpose not in allowed_purposes:
                raise InteractiveVaultError(
                    "VAULT_PURPOSE_MISMATCH",
                    "credential kind does not permit the requested purpose",
                )
            secrets_by_name: dict[str, SecretValue] = {}
            try:
                for field_name, wrapped in current.protected_fields.items():
                    plaintext = unprotect_secret_current_user(
                        wrapped,
                        context=self._field_context(current.metadata, field_name),
                    )
                    secrets_by_name[field_name] = SecretValue(plaintext)
            except Exception:
                for secret in secrets_by_name.values():
                    secret.clear()
                raise
            resolved = ResolvedVaultCredential(current.metadata, secrets_by_name)
        except Exception as cause:
            self._audit_access(
                credential_id,
                None if current is None else current.metadata.version,
                purpose,
                "DENIED",
                _reason_code(cause),
            )
            if isinstance(cause, InteractiveVaultError):
                raise
            if isinstance(cause, DpapiError):
                raise InteractiveVaultError(
                    "VAULT_DECRYPT_FAILED",
                    "credential could not be decrypted for the current user",
                ) from cause
            raise InteractiveVaultError(
                "VAULT_ACCESS_DENIED",
                "credential access was denied",
            ) from cause

        try:
            self._audit_access(
                credential_id,
                current.metadata.version,
                purpose,
                "ALLOWED",
                "ACCESS_GRANTED",
            )
        except Exception:
            resolved.clear()
            raise
        return resolved

    def list_access_audits(self) -> tuple[VaultAccessAudit, ...]:
        self._require_current_identity()
        records: list[VaultAccessAudit] = []
        for path in sorted(self._audit_root.glob("*.json")):
            value = _json_object(path.read_bytes(), "vault audit")
            if set(value) != {
                "actor_sid",
                "audit_id",
                "credential_id",
                "credential_version",
                "outcome",
                "purpose",
                "reason_code",
                "timestamp_ns",
            }:
                raise InteractiveVaultError("VAULT_AUDIT_INVALID", "vault audit is invalid")
            try:
                record = VaultAccessAudit(
                    audit_id=_required_text(value["audit_id"], "audit_id"),
                    credential_id=_required_text(value["credential_id"], "credential_id"),
                    credential_version=value["credential_version"],
                    actor_sid=_required_text(value["actor_sid"], "actor_sid"),
                    purpose=_required_text(value["purpose"], "purpose"),
                    outcome=_required_text(value["outcome"], "outcome"),
                    reason_code=_required_text(value["reason_code"], "reason_code"),
                    timestamp_ns=_non_negative_int(value["timestamp_ns"], "timestamp_ns"),
                )
                if record.credential_version is not None:
                    _positive_int(record.credential_version, "credential_version")
                if record.outcome not in {"ALLOWED", "DENIED"}:
                    raise ValueError("invalid audit outcome")
                VaultAccessPurpose(record.purpose)
            except (TypeError, ValueError) as cause:
                raise InteractiveVaultError(
                    "VAULT_AUDIT_INVALID",
                    "vault audit content is invalid",
                ) from cause
            records.append(record)
        return tuple(sorted(records, key=lambda item: (item.timestamp_ns, item.audit_id)))

    def _write_version(
        self,
        credential_id: str,
        *,
        kind: CredentialKind,
        label: str,
        public_fields: Mapping[str, str],
        secret_fields: Mapping[str, SecretValue],
        expected_version: int | None,
    ) -> VaultCredentialMetadata:
        _required_text(credential_id, "credential_id")
        _required_text(label, "label")
        if not isinstance(kind, CredentialKind):
            raise TypeError("kind must be CredentialKind")
        public = _public_fields(public_fields)
        if not isinstance(secret_fields, Mapping):
            raise TypeError("secret_fields must be a mapping")
        owned = dict(secret_fields)
        try:
            self._require_current_identity()
            if not all(
                isinstance(name, str) and isinstance(value, SecretValue)
                for name, value in owned.items()
            ):
                raise TypeError("secret_fields must contain string keys and SecretValue values")
            _validate_field_contract(kind, set(public), set(owned))
            previous: _StoredCredential | None
            try:
                previous = self._load_latest(credential_id, include_deleted=True)
            except InteractiveVaultError as error:
                if error.code != "VAULT_CREDENTIAL_NOT_FOUND":
                    raise
                previous = None
            if expected_version is None:
                if previous is not None:
                    raise InteractiveVaultError(
                        "VAULT_CREDENTIAL_EXISTS",
                        "credential already exists",
                    )
                version = 1
                created_at_ns = self._clock_ns()
            else:
                if previous is None or previous.deleted:
                    raise InteractiveVaultError(
                        "VAULT_CREDENTIAL_NOT_FOUND",
                        "credential is unavailable",
                    )
                if previous.metadata.version != expected_version:
                    raise InteractiveVaultError(
                        "VAULT_VERSION_CONFLICT",
                        "credential version does not match",
                    )
                if previous.metadata.kind is not kind:
                    raise InteractiveVaultError(
                        "VAULT_KIND_CHANGE_FORBIDDEN",
                        "credential kind cannot change during rotation",
                    )
                version = expected_version + 1
                created_at_ns = previous.metadata.created_at_ns
            updated_at_ns = self._clock_ns()
            metadata = VaultCredentialMetadata(
                credential_id=credential_id,
                kind=kind,
                label=label,
                version=version,
                owner_sid=self._owner_sid,
                public_fields=public,
                secret_field_names=tuple(owned),
                created_at_ns=created_at_ns,
                updated_at_ns=updated_at_ns,
            )
            wrapped_fields = {
                name: protect_secret_current_user(
                    secret.reveal_bytes(),
                    context=self._field_context(metadata, name),
                    description="NetVerify Studio interactive credential",
                )
                for name, secret in sorted(owned.items())
            }
            record = {
                "created_at_ns": created_at_ns,
                "credential_id": credential_id,
                "deleted": False,
                "kind": kind.value,
                "label": label,
                "owner_sid": self._owner_sid,
                "protected_fields": {
                    name: wrapped.to_dict() for name, wrapped in wrapped_fields.items()
                },
                "public_fields": public,
                "schema_version": _SCHEMA_VERSION,
                "updated_at_ns": updated_at_ns,
                "vault_id": self._vault_id,
                "version": version,
            }
            self._commit_record(credential_id, version, record)
            return metadata
        finally:
            seen: set[int] = set()
            for secret in owned.values():
                if isinstance(secret, SecretValue) and id(secret) not in seen:
                    seen.add(id(secret))
                    secret.clear()

    def _load_or_create_header(self) -> None:
        path = self._root / "vault.json"
        record = {
            "created_at_ns": self._clock_ns(),
            "owner_sid": self._owner_sid,
            "schema_version": _VAULT_SCHEMA_VERSION,
            "vault_id": self._vault_id,
        }
        if _durable_create(path, _canonical_json(record)):
            return
        value = _json_object(path.read_bytes(), "vault header")
        if set(value) != {"created_at_ns", "owner_sid", "schema_version", "vault_id"}:
            raise InteractiveVaultError("VAULT_HEADER_INVALID", "vault header is invalid")
        if (
            value.get("schema_version") != _VAULT_SCHEMA_VERSION
            or value.get("vault_id") != self._vault_id
        ):
            raise InteractiveVaultError("VAULT_HEADER_INVALID", "vault header does not match")
        if value.get("owner_sid") != self._owner_sid:
            raise InteractiveVaultError(
                "VAULT_OWNER_MISMATCH",
                "vault belongs to another Windows user",
            )
        _non_negative_int(value.get("created_at_ns"), "created_at_ns")

    def _require_current_identity(self) -> None:
        effective_sid = _required_text(self._identity_provider(), "effective user SID")
        if effective_sid != self._owner_sid:
            raise InteractiveVaultError(
                "VAULT_OWNER_MISMATCH",
                "credential access requires the vault owner",
            )

    def _commit_record(
        self,
        credential_id: str,
        version: int,
        record: Mapping[str, object],
    ) -> None:
        directory = self._credential_directory(credential_id)
        directory.mkdir(exist_ok=True)
        resolved = directory.resolve(strict=True)
        try:
            resolved.relative_to(self._credential_root)
        except ValueError as cause:
            raise InteractiveVaultError(
                "VAULT_PATH_INVALID", "credential path is invalid"
            ) from cause
        path = resolved / f"{version:020d}.json"
        if not _durable_create(path, _canonical_json(record)):
            raise InteractiveVaultError(
                "VAULT_VERSION_CONFLICT",
                "credential version already exists",
            )

    def _load_latest(
        self,
        credential_id: str,
        *,
        include_deleted: bool,
    ) -> _StoredCredential:
        _required_text(credential_id, "credential_id")
        directory = self._credential_directory(credential_id)
        if not directory.is_dir():
            raise InteractiveVaultError("VAULT_CREDENTIAL_NOT_FOUND", "credential is unavailable")
        current = self._load_latest_from_directory(directory)
        if current.metadata.credential_id != credential_id or (
            current.deleted and not include_deleted
        ):
            raise InteractiveVaultError("VAULT_CREDENTIAL_NOT_FOUND", "credential is unavailable")
        return current

    def _load_latest_from_directory(self, directory: Path) -> _StoredCredential:
        paths = sorted(directory.glob("[0-9][0-9]*.json"))
        if not paths:
            raise InteractiveVaultError("VAULT_CREDENTIAL_NOT_FOUND", "credential is unavailable")
        return self._parse_record(paths[-1].read_bytes())

    def _parse_record(self, content: bytes) -> _StoredCredential:
        value = _json_object(content, "credential record")
        if set(value) != {
            "created_at_ns",
            "credential_id",
            "deleted",
            "kind",
            "label",
            "owner_sid",
            "protected_fields",
            "public_fields",
            "schema_version",
            "updated_at_ns",
            "vault_id",
            "version",
        }:
            raise InteractiveVaultError("VAULT_RECORD_INVALID", "credential record is invalid")
        try:
            if value["schema_version"] != _SCHEMA_VERSION or value["vault_id"] != self._vault_id:
                raise ValueError("record schema or vault mismatch")
            if value["owner_sid"] != self._owner_sid:
                raise InteractiveVaultError(
                    "VAULT_OWNER_MISMATCH",
                    "credential belongs to another Windows user",
                )
            kind = CredentialKind(value["kind"])
            public = _public_fields(value["public_fields"])
            protected_value = value["protected_fields"]
            if not isinstance(protected_value, dict):
                raise TypeError("protected_fields must be an object")
            protected: dict[str, WrappedSecret] = {}
            for name, raw in protected_value.items():
                _required_text(name, "protected field name")
                if not isinstance(raw, dict) or set(raw) != {
                    "context_sha256",
                    "description",
                    "protected_value_b64",
                    "scope",
                }:
                    raise ValueError("protected field is invalid")
                protected[name] = WrappedSecret(
                    scope=_required_text(raw["scope"], "scope"),
                    protected_value_b64=_required_text(
                        raw["protected_value_b64"], "protected_value_b64"
                    ),
                    context_sha256=_required_text(raw["context_sha256"], "context_sha256"),
                    description=_required_text(raw["description"], "description"),
                )
            deleted = value["deleted"]
            if not isinstance(deleted, bool):
                raise TypeError("deleted must be boolean")
            if deleted and protected:
                raise ValueError("deleted records cannot retain protected fields")
            if not deleted:
                _validate_field_contract(kind, set(public), set(protected))
            secret_names = (
                tuple(protected) if not deleted else tuple(sorted(_FIELD_CONTRACTS[kind][1][0]))
            )
            metadata = VaultCredentialMetadata(
                credential_id=_required_text(value["credential_id"], "credential_id"),
                kind=kind,
                label=_required_text(value["label"], "label"),
                version=_positive_int(value["version"], "version"),
                owner_sid=self._owner_sid,
                public_fields=public,
                secret_field_names=secret_names,
                created_at_ns=_non_negative_int(value["created_at_ns"], "created_at_ns"),
                updated_at_ns=_non_negative_int(value["updated_at_ns"], "updated_at_ns"),
            )
            return _StoredCredential(metadata, MappingProxyType(protected), deleted)
        except InteractiveVaultError:
            raise
        except (KeyError, TypeError, ValueError) as cause:
            raise InteractiveVaultError(
                "VAULT_RECORD_INVALID",
                "credential record content is invalid",
            ) from cause

    def _field_context(self, metadata: VaultCredentialMetadata, field_name: str) -> bytes:
        payload = {
            "credential_id": metadata.credential_id,
            "field_name": field_name,
            "kind": metadata.kind.value,
            "label": metadata.label,
            "owner_sid": metadata.owner_sid,
            "public_fields": dict(metadata.public_fields),
            "schema_version": _SCHEMA_VERSION,
            "vault_id": self._vault_id,
            "version": metadata.version,
        }
        return b"netverify-interactive-vault/v1\0" + _canonical_json(payload)

    def _audit_access(
        self,
        credential_id: str,
        credential_version: int | None,
        purpose: VaultAccessPurpose,
        outcome: str,
        reason_code: str,
    ) -> None:
        try:
            record = VaultAccessAudit(
                audit_id=_required_text(self._id_factory(), "audit_id"),
                credential_id=credential_id,
                credential_version=credential_version,
                actor_sid=_required_text(self._identity_provider(), "effective user SID"),
                purpose=purpose.value,
                outcome=outcome,
                reason_code=reason_code,
                timestamp_ns=self._clock_ns(),
            )
            path = self._audit_root / f"{_name_hash(record.audit_id)}.json"
            if not _durable_create(path, _canonical_json(record.to_dict())):
                raise InteractiveVaultError("VAULT_AUDIT_CONFLICT", "vault audit ID conflicts")
        except Exception as cause:
            if isinstance(cause, InteractiveVaultError) and cause.code == "VAULT_AUDIT_FAILED":
                raise
            raise InteractiveVaultError(
                "VAULT_AUDIT_FAILED",
                "credential access audit could not be committed",
            ) from cause

    def _credential_directory(self, credential_id: str) -> Path:
        return self._credential_root / _name_hash(credential_id)


def _validate_field_contract(
    kind: CredentialKind,
    public_names: set[str],
    secret_names: set[str],
) -> None:
    expected_public, allowed_secret_sets, _ = _FIELD_CONTRACTS[kind]
    if public_names != expected_public or frozenset(secret_names) not in allowed_secret_sets:
        raise ValueError("credential fields do not match the credential kind")


def _public_fields(value: object) -> dict[str, str]:
    if not isinstance(value, Mapping):
        raise TypeError("public_fields must be a mapping")
    result: dict[str, str] = {}
    for key, item in value.items():
        key_text = _required_text(key, "public field name")
        item_text = _required_text(item, "public field value")
        if (
            len(key_text.encode("utf-8")) > _MAX_TEXT_BYTES
            or len(item_text.encode("utf-8")) > _MAX_TEXT_BYTES
        ):
            raise ValueError("public credential field exceeds size limit")
        result[key_text] = item_text
    return result


def _secure_root(value: Path | str) -> Path:
    root = Path(value)
    if not root.is_absolute():
        raise ValueError("interactive vault root must be absolute")
    root.mkdir(parents=True, exist_ok=True)
    if not root.is_dir():
        raise ValueError("interactive vault root must be a directory")
    return root.resolve(strict=True)


def _child_directory(root: Path, name: str) -> Path:
    child = root / name
    child.mkdir(exist_ok=True)
    resolved = child.resolve(strict=True)
    try:
        resolved.relative_to(root)
    except ValueError as cause:
        raise ValueError("interactive vault directory escapes its root") from cause
    if not resolved.is_dir():
        raise ValueError("interactive vault child must be a directory")
    return resolved


def _durable_create(path: Path, content: bytes) -> bool:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    try:
        descriptor = os.open(path, flags, 0o600)
    except FileExistsError:
        return False
    try:
        with os.fdopen(descriptor, "wb") as stream:
            descriptor = -1
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
    except Exception:
        if descriptor >= 0:
            os.close(descriptor)
        try:
            path.unlink()
        except OSError:
            pass
        raise
    return True


def _canonical_json(value: Mapping[str, object]) -> bytes:
    try:
        return json.dumps(
            value,
            allow_nan=False,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    except (TypeError, ValueError) as cause:
        raise InteractiveVaultError(
            "VAULT_RECORD_INVALID",
            "vault record is not canonical JSON",
        ) from cause


def _json_object(content: bytes, label: str) -> dict[str, object]:
    try:
        value = json.loads(content)
    except (UnicodeDecodeError, json.JSONDecodeError) as cause:
        raise InteractiveVaultError("VAULT_RECORD_INVALID", f"{label} is invalid") from cause
    if not isinstance(value, dict):
        raise InteractiveVaultError("VAULT_RECORD_INVALID", f"{label} must be an object")
    return value


def _name_hash(value: str) -> str:
    return hashlib.sha256(_required_text(value, "identity").encode("utf-8")).hexdigest()


def _required_text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} is required")
    if len(value.encode("utf-8")) > _MAX_TEXT_BYTES:
        raise ValueError(f"{label} exceeds size limit")
    return value


def _positive_int(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{label} must be a positive integer")
    return value


def _non_negative_int(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{label} must be a non-negative integer")
    return value


def _reason_code(error: Exception) -> str:
    if isinstance(error, InteractiveVaultError):
        return error.code
    if isinstance(error, DpapiError):
        return "VAULT_DECRYPT_FAILED"
    if isinstance(error, TypeError):
        return "VAULT_INPUT_INVALID"
    return "VAULT_ACCESS_DENIED"
