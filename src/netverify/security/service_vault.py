"""POST-V1 credential vault owned by an unattended Windows service identity."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from types import MappingProxyType
from typing import Protocol

from .dpapi import (
    DpapiError,
    WrappedSecret,
    current_user_sid,
    protect_secret_current_user,
    protect_secret_local_machine,
    unprotect_secret_current_user,
    unprotect_secret_local_machine,
)
from .interactive_vault import (
    CredentialKind,
    ResolvedVaultCredential,
    VaultAccessAudit,
    VaultAccessPurpose,
    VaultCredentialMetadata,
)
from .redaction import SecretValue

_VAULT_SCHEMA = "service-credential-vault/v1"
_CREDENTIAL_SCHEMA = "service-credential/v1"
_SID = re.compile(r"^S-1-[0-9]+(?:-[0-9]+)+$")
_MAX_TEXT_BYTES = 4096
_MAX_CREDENTIALS = 100_000
_FIELD_CONTRACTS: dict[
    CredentialKind,
    tuple[frozenset[str], tuple[frozenset[str], ...], frozenset[VaultAccessPurpose]],
] = {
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


class ServiceVaultError(RuntimeError):
    """Stable service-vault failure which never includes credential material."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


class ServiceVaultAccountKind(str, Enum):
    LOCAL_SERVICE = "local_service"
    MANAGED = "managed_service_account"
    DESIGNATED = "designated_service_account"


class ServiceVaultDpapiScope(str, Enum):
    CURRENT_USER = "CurrentUser"
    LOCAL_MACHINE = "LocalMachine"


class RemoteWindowsIdentityUse(str, Enum):
    NONE = "none"
    SMB = "smb"
    SSPI = "sspi"


@dataclass(frozen=True, slots=True)
class ServiceVaultIdentity:
    account_kind: ServiceVaultAccountKind
    account_name: str
    account_sid: str
    service_sid: str
    profile_loaded: bool

    def __post_init__(self) -> None:
        if not isinstance(self.account_kind, ServiceVaultAccountKind):
            raise TypeError("service vault account kind is invalid")
        _text(self.account_name, "service account name")
        _sid(self.account_sid, "service account SID")
        _sid(self.service_sid, "service SID")
        if not isinstance(self.profile_loaded, bool):
            raise TypeError("service profile-loaded flag must be boolean")
        if (
            self.account_kind is ServiceVaultAccountKind.LOCAL_SERVICE
            and self.account_name.casefold() != r"nt authority\localservice".casefold()
        ):
            raise ValueError("LocalService account name is invalid")


class ServiceDaclEvidence(Protocol):
    service_sid: str
    protected_from_inheritance: bool
    broad_principals_present: bool
    allowed_application_sids: tuple[str, ...]
    path_sddl_sha256: tuple[tuple[str, str], ...]


class ServiceDaclInspector(Protocol):
    def inspect(
        self,
        service_sid: str,
        paths: tuple[Path, ...],
    ) -> ServiceDaclEvidence: ...


@dataclass(frozen=True, slots=True)
class ServiceVaultReadinessReceipt:
    vault_id: str
    account_sid: str
    service_sid: str
    scope: ServiceVaultDpapiScope
    dacl_set_sha256: str | None
    isolation_provider: str
    dpapi_service_isolation_claimed: bool
    verified_at_ns: int


@dataclass(frozen=True, slots=True)
class ServiceRemoteIdentityReceipt:
    account_kind: ServiceVaultAccountKind
    account_sid: str
    use: RemoteWindowsIdentityUse
    supported: bool


@dataclass(frozen=True, slots=True)
class _StoredServiceCredential:
    metadata: VaultCredentialMetadata
    protected_fields: Mapping[str, WrappedSecret]
    deleted: bool


class ServiceCredentialVault:
    """Versioned credential vault bound to one effective service account SID."""

    def __init__(
        self,
        root: Path | str,
        identity: ServiceVaultIdentity,
        *,
        scope: ServiceVaultDpapiScope = ServiceVaultDpapiScope.CURRENT_USER,
        vault_id: str = "service-default",
        dacl_inspector: ServiceDaclInspector | None = None,
        identity_provider: Callable[[], str] = current_user_sid,
        id_factory: Callable[[], str] = lambda: secrets.token_hex(16),
        clock_ns: Callable[[], int] = time.time_ns,
    ) -> None:
        if not isinstance(identity, ServiceVaultIdentity):
            raise TypeError("service vault identity is required")
        if not isinstance(scope, ServiceVaultDpapiScope):
            raise TypeError("service vault DPAPI scope is invalid")
        _text(vault_id, "service vault ID")
        if not callable(identity_provider) or not callable(id_factory) or not callable(clock_ns):
            raise TypeError("service vault providers must be callable")
        self._identity = identity
        self._scope = scope
        self._vault_id = vault_id
        self._dacl_inspector = dacl_inspector
        self._identity_provider = identity_provider
        self._id_factory = id_factory
        self._clock_ns = clock_ns
        self._root = _service_root(
            root,
            require_existing=scope is ServiceVaultDpapiScope.LOCAL_MACHINE,
        )
        self._header_path = self._root / "service-vault.json"
        if scope is ServiceVaultDpapiScope.LOCAL_MACHINE:
            if dacl_inspector is None:
                raise ServiceVaultError(
                    "SERVICE_VAULT_DACL_INSPECTOR_REQUIRED",
                    "LocalMachine service vault requires a DACL inspector",
                )
            if not self._header_path.is_file():
                raise ServiceVaultError(
                    "SERVICE_VAULT_PREPROVISION_REQUIRED",
                    "LocalMachine vault root and key metadata must be pre-provisioned",
                )
        self._require_ready()
        self._load_or_initialize_header()
        self._credential_root = _child_directory(self._root, "credentials")
        self._audit_root = _child_directory(self._root, "audit")
        self._require_ready()

    @property
    def identity(self) -> ServiceVaultIdentity:
        return self._identity

    @property
    def scope(self) -> ServiceVaultDpapiScope:
        return self._scope

    @property
    def vault_id(self) -> str:
        return self._vault_id

    def readiness(self) -> ServiceVaultReadinessReceipt:
        return self._require_ready()

    def preflight_remote_identity(
        self,
        use: RemoteWindowsIdentityUse,
    ) -> ServiceRemoteIdentityReceipt:
        if not isinstance(use, RemoteWindowsIdentityUse):
            raise TypeError("remote Windows identity use is invalid")
        self._require_ready()
        if (
            use is not RemoteWindowsIdentityUse.NONE
            and self._identity.account_kind is ServiceVaultAccountKind.LOCAL_SERVICE
        ):
            raise ServiceVaultError(
                "SERVICE_VAULT_REMOTE_IDENTITY_UNAVAILABLE",
                "LocalService cannot be used for SMB or SSPI remote identity",
            )
        return ServiceRemoteIdentityReceipt(
            self._identity.account_kind,
            self._identity.account_sid,
            use,
            True,
        )

    def create(
        self,
        credential_id: str,
        *,
        kind: CredentialKind,
        label: str,
        public_fields: Mapping[str, str],
        secret_fields: Mapping[str, SecretValue],
    ) -> VaultCredentialMetadata:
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
        _positive(expected_version, "credential version")
        return self._write_version(
            credential_id,
            kind=kind,
            label=label,
            public_fields=public_fields,
            secret_fields=secret_fields,
            expected_version=expected_version,
        )

    def delete(self, credential_id: str, *, expected_version: int) -> None:
        self._require_ready()
        _text(credential_id, "credential ID")
        _positive(expected_version, "credential version")
        current = self._load_latest(credential_id, include_deleted=True)
        if current.deleted:
            raise ServiceVaultError(
                "SERVICE_VAULT_CREDENTIAL_NOT_FOUND",
                "service credential is unavailable",
            )
        if current.metadata.version != expected_version:
            raise ServiceVaultError(
                "SERVICE_VAULT_VERSION_CONFLICT",
                "service credential version does not match",
            )
        record = self._record_payload(
            current.metadata,
            version=expected_version + 1,
            updated_at_ns=self._clock_ns(),
            protected_fields={},
            deleted=True,
        )
        self._commit_record(credential_id, expected_version + 1, record)
        self._require_ready()

    def get_metadata(self, credential_id: str) -> VaultCredentialMetadata:
        self._require_ready()
        return self._load_latest(credential_id, include_deleted=False).metadata

    def resolve(
        self,
        credential_id: str,
        *,
        purpose: VaultAccessPurpose,
    ) -> ResolvedVaultCredential:
        if not isinstance(purpose, VaultAccessPurpose):
            raise TypeError("service vault purpose is invalid")
        self._require_ready()
        current: _StoredServiceCredential | None = None
        resolved: dict[str, SecretValue] = {}
        try:
            current = self._load_latest(credential_id, include_deleted=False)
            allowed = _FIELD_CONTRACTS[current.metadata.kind][2]
            if purpose not in allowed:
                raise ServiceVaultError(
                    "SERVICE_VAULT_PURPOSE_MISMATCH",
                    "service credential purpose is not allowed",
                )
            for field_name, wrapped in current.protected_fields.items():
                plaintext = self._unprotect(
                    wrapped,
                    context=self._field_context(current.metadata, field_name),
                )
                resolved[field_name] = SecretValue(plaintext)
            self._require_ready()
            self._audit_access(
                credential_id,
                current.metadata.version,
                purpose,
                "ALLOWED",
                "ACCESS_GRANTED",
            )
            return ResolvedVaultCredential(current.metadata, resolved)
        except Exception as cause:
            for secret in resolved.values():
                secret.clear()
            version = None if current is None else current.metadata.version
            if not (
                isinstance(cause, ServiceVaultError) and cause.code == "SERVICE_VAULT_AUDIT_FAILED"
            ):
                self._audit_access(
                    credential_id,
                    version,
                    purpose,
                    "DENIED",
                    _reason_code(cause),
                )
            if isinstance(cause, ServiceVaultError):
                raise
            raise ServiceVaultError(
                "SERVICE_VAULT_DECRYPT_FAILED",
                "service credential could not be decrypted",
            ) from cause

    def list_access_audits(self) -> tuple[VaultAccessAudit, ...]:
        self._require_ready()
        result = []
        for path in sorted(self._audit_root.glob("*.json")):
            value = _json_object(path.read_bytes(), "service vault audit")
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
                raise ServiceVaultError(
                    "SERVICE_VAULT_AUDIT_INVALID",
                    "service vault audit fields are invalid",
                )
            try:
                record = VaultAccessAudit(
                    _string(value["audit_id"], "audit ID"),
                    _string(value["credential_id"], "credential ID"),
                    value["credential_version"],
                    _string(value["actor_sid"], "audit actor SID"),
                    _string(value["purpose"], "audit purpose"),
                    _string(value["outcome"], "audit outcome"),
                    _string(value["reason_code"], "audit reason"),
                    _nonnegative(value["timestamp_ns"], "audit timestamp"),
                )
                if record.credential_version is not None:
                    _positive(record.credential_version, "audit credential version")
                if record.outcome not in {"ALLOWED", "DENIED"}:
                    raise ValueError
                VaultAccessPurpose(record.purpose)
            except (TypeError, ValueError) as cause:
                raise ServiceVaultError(
                    "SERVICE_VAULT_AUDIT_INVALID",
                    "service vault audit content is invalid",
                ) from cause
            result.append(record)
        return tuple(sorted(result, key=lambda item: (item.timestamp_ns, item.audit_id)))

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
        _text(credential_id, "credential ID")
        _text(label, "credential label")
        if not isinstance(kind, CredentialKind):
            raise TypeError("credential kind is invalid")
        public = _public_fields(public_fields)
        if not isinstance(secret_fields, Mapping):
            raise TypeError("secret fields must be a mapping")
        owned = dict(secret_fields)
        try:
            self._require_ready()
            if not all(
                isinstance(name, str) and isinstance(secret, SecretValue)
                for name, secret in owned.items()
            ):
                raise TypeError("service secret fields are invalid")
            _validate_contract(kind, set(public), set(owned))
            try:
                previous = self._load_latest(credential_id, include_deleted=True)
            except ServiceVaultError as error:
                if error.code != "SERVICE_VAULT_CREDENTIAL_NOT_FOUND":
                    raise
                previous = None
            if expected_version is None:
                if previous is not None:
                    raise ServiceVaultError(
                        "SERVICE_VAULT_CREDENTIAL_EXISTS",
                        "service credential already exists",
                    )
                version = 1
                created_at_ns = self._clock_ns()
            else:
                if previous is None or previous.deleted:
                    raise ServiceVaultError(
                        "SERVICE_VAULT_CREDENTIAL_NOT_FOUND",
                        "service credential is unavailable",
                    )
                if previous.metadata.version != expected_version:
                    raise ServiceVaultError(
                        "SERVICE_VAULT_VERSION_CONFLICT",
                        "service credential version does not match",
                    )
                if previous.metadata.kind is not kind:
                    raise ServiceVaultError(
                        "SERVICE_VAULT_KIND_CHANGE_FORBIDDEN",
                        "service credential kind cannot change",
                    )
                version = expected_version + 1
                created_at_ns = previous.metadata.created_at_ns
            updated_at_ns = self._clock_ns()
            metadata = VaultCredentialMetadata(
                credential_id,
                kind,
                label,
                version,
                self._identity.account_sid,
                public,
                tuple(owned),
                created_at_ns,
                updated_at_ns,
            )
            protected = {
                name: self._protect(
                    secret.reveal_bytes(),
                    context=self._field_context(metadata, name),
                )
                for name, secret in sorted(owned.items())
            }
            record = self._record_payload(
                metadata,
                version=version,
                updated_at_ns=updated_at_ns,
                protected_fields=protected,
                deleted=False,
            )
            self._commit_record(credential_id, version, record)
            self._require_ready()
            return metadata
        finally:
            seen: set[int] = set()
            for secret in owned.values():
                if isinstance(secret, SecretValue) and id(secret) not in seen:
                    seen.add(id(secret))
                    secret.clear()

    def _record_payload(
        self,
        metadata: VaultCredentialMetadata,
        *,
        version: int,
        updated_at_ns: int,
        protected_fields: Mapping[str, WrappedSecret],
        deleted: bool,
    ) -> dict[str, object]:
        return {
            "account_sid": self._identity.account_sid,
            "created_at_ns": metadata.created_at_ns,
            "credential_id": metadata.credential_id,
            "deleted": deleted,
            "dpapi_scope": self._scope.value,
            "kind": metadata.kind.value,
            "label": metadata.label,
            "protected_fields": {
                name: value.to_dict() for name, value in sorted(protected_fields.items())
            },
            "public_fields": dict(metadata.public_fields),
            "schema_version": _CREDENTIAL_SCHEMA,
            "service_sid": self._identity.service_sid,
            "updated_at_ns": updated_at_ns,
            "vault_id": self._vault_id,
            "version": version,
        }

    def _load_latest(
        self,
        credential_id: str,
        *,
        include_deleted: bool,
    ) -> _StoredServiceCredential:
        _text(credential_id, "credential ID")
        directory = self._credential_root / _name_hash(credential_id)
        if not directory.is_dir():
            raise ServiceVaultError(
                "SERVICE_VAULT_CREDENTIAL_NOT_FOUND",
                "service credential is unavailable",
            )
        paths = sorted(directory.glob("[0-9][0-9]*.json"))
        if not paths:
            raise ServiceVaultError(
                "SERVICE_VAULT_CREDENTIAL_NOT_FOUND",
                "service credential is unavailable",
            )
        current = self._parse_record(paths[-1].read_bytes())
        if current.metadata.credential_id != credential_id or (
            current.deleted and not include_deleted
        ):
            raise ServiceVaultError(
                "SERVICE_VAULT_CREDENTIAL_NOT_FOUND",
                "service credential is unavailable",
            )
        return current

    def _parse_record(self, content: bytes) -> _StoredServiceCredential:
        value = _json_object(content, "service credential")
        if set(value) != {
            "account_sid",
            "created_at_ns",
            "credential_id",
            "deleted",
            "dpapi_scope",
            "kind",
            "label",
            "protected_fields",
            "public_fields",
            "schema_version",
            "service_sid",
            "updated_at_ns",
            "vault_id",
            "version",
        }:
            raise ServiceVaultError(
                "SERVICE_VAULT_RECORD_INVALID",
                "service credential fields are invalid",
            )
        try:
            if (
                value["schema_version"] != _CREDENTIAL_SCHEMA
                or value["vault_id"] != self._vault_id
                or value["account_sid"] != self._identity.account_sid
                or value["service_sid"] != self._identity.service_sid
                or value["dpapi_scope"] != self._scope.value
            ):
                raise ValueError
            kind = CredentialKind(value["kind"])
            public = _public_fields(value["public_fields"])
            protected_value = value["protected_fields"]
            if not isinstance(protected_value, dict):
                raise TypeError
            protected: dict[str, WrappedSecret] = {}
            for name, raw in protected_value.items():
                _text(name, "protected field name")
                if not isinstance(raw, dict) or set(raw) != {
                    "context_sha256",
                    "description",
                    "protected_value_b64",
                    "scope",
                }:
                    raise ValueError
                protected[name] = WrappedSecret(
                    _string(raw["scope"], "protected scope"),
                    _string(raw["protected_value_b64"], "protected value"),
                    _string(raw["context_sha256"], "protected context"),
                    _string(raw["description"], "protected description"),
                )
            deleted = value["deleted"]
            if not isinstance(deleted, bool) or (deleted and protected):
                raise ValueError
            if not deleted:
                _validate_contract(kind, set(public), set(protected))
            secret_names = (
                tuple(protected) if not deleted else tuple(sorted(_FIELD_CONTRACTS[kind][1][0]))
            )
            metadata = VaultCredentialMetadata(
                _string(value["credential_id"], "credential ID"),
                kind,
                _string(value["label"], "credential label"),
                _positive(value["version"], "credential version"),
                self._identity.account_sid,
                public,
                secret_names,
                _nonnegative(value["created_at_ns"], "credential created time"),
                _nonnegative(value["updated_at_ns"], "credential updated time"),
            )
            return _StoredServiceCredential(metadata, MappingProxyType(protected), deleted)
        except (KeyError, TypeError, ValueError) as cause:
            raise ServiceVaultError(
                "SERVICE_VAULT_RECORD_INVALID",
                "service credential content is invalid",
            ) from cause

    def _commit_record(
        self,
        credential_id: str,
        version: int,
        record: Mapping[str, object],
    ) -> None:
        if (
            sum(1 for _ in self._credential_root.iterdir()) >= _MAX_CREDENTIALS
            and not (self._credential_root / _name_hash(credential_id)).exists()
        ):
            raise ServiceVaultError(
                "SERVICE_VAULT_CREDENTIAL_LIMIT",
                "service credential count limit is reached",
            )
        directory = _child_directory(self._credential_root, _name_hash(credential_id))
        path = directory / f"{version:020d}.json"
        if not _durable_create(path, _canonical_json(record)):
            raise ServiceVaultError(
                "SERVICE_VAULT_VERSION_CONFLICT",
                "service credential version already exists",
            )

    def _load_or_initialize_header(self) -> None:
        record = {
            "account_kind": self._identity.account_kind.value,
            "account_name": self._identity.account_name,
            "account_sid": self._identity.account_sid,
            "created_at_ns": self._clock_ns(),
            "dpapi_scope": self._scope.value,
            "schema_version": _VAULT_SCHEMA,
            "service_sid": self._identity.service_sid,
            "vault_id": self._vault_id,
        }
        if self._scope is ServiceVaultDpapiScope.CURRENT_USER:
            if _durable_create(self._header_path, _canonical_json(record)):
                return
        elif self._header_path.stat().st_size == 0:
            _durable_write_existing(self._header_path, _canonical_json(record))
            return
        value = _json_object(self._header_path.read_bytes(), "service vault header")
        expected = dict(record)
        expected.pop("created_at_ns")
        actual = dict(value)
        created = actual.pop("created_at_ns", None)
        if actual != expected:
            raise ServiceVaultError(
                "SERVICE_VAULT_HEADER_MISMATCH",
                "service vault header differs from the configured identity",
            )
        _nonnegative(created, "service vault created time")

    def _require_ready(self) -> ServiceVaultReadinessReceipt:
        effective_sid = _string(self._identity_provider(), "effective service account SID")
        if effective_sid != self._identity.account_sid:
            raise ServiceVaultError(
                "SERVICE_VAULT_ACCOUNT_MISMATCH",
                "service vault requires the configured effective account SID",
            )
        if self._scope is ServiceVaultDpapiScope.CURRENT_USER:
            if not self._identity.profile_loaded:
                raise ServiceVaultError(
                    "SERVICE_VAULT_PROFILE_NOT_LOADED",
                    "CurrentUser service vault requires a loaded service profile",
                )
            return ServiceVaultReadinessReceipt(
                self._vault_id,
                self._identity.account_sid,
                self._identity.service_sid,
                self._scope,
                None,
                "dedicated-service-identity-current-user",
                True,
                self._clock_ns(),
            )
        if self._dacl_inspector is None or not self._header_path.is_file():
            raise ServiceVaultError(
                "SERVICE_VAULT_DACL_INSPECTOR_REQUIRED",
                "LocalMachine service vault requires DACL inspection",
            )
        try:
            evidence = self._dacl_inspector.inspect(
                self._identity.service_sid,
                (self._root, self._header_path),
            )
            bindings = tuple(evidence.path_sddl_sha256)
        except ServiceVaultError:
            raise
        except Exception as cause:
            raise ServiceVaultError(
                "SERVICE_VAULT_DACL_INSPECTION_FAILED",
                "LocalMachine service vault DACL inspection failed",
            ) from cause
        expected_paths = {str(self._root), str(self._header_path)}
        if (
            evidence.service_sid != self._identity.service_sid
            or evidence.protected_from_inheritance is not True
            or evidence.broad_principals_present is not False
            or evidence.allowed_application_sids != (self._identity.service_sid,)
            or bindings != tuple(sorted(set(bindings)))
            or {item[0] for item in bindings} != expected_paths
        ):
            raise ServiceVaultError(
                "SERVICE_VAULT_DACL_UNSAFE",
                "LocalMachine vault DACL is not service-SID-only",
            )
        for path, digest in bindings:
            _text(path, "DACL evidence path")
            _sha256(digest, "DACL SDDL hash")
        dacl_hash = hashlib.sha256(
            _canonical_json(
                {
                    "bindings": [list(item) for item in sorted(bindings)],
                    "service_sid": self._identity.service_sid,
                }
            )
        ).hexdigest()
        return ServiceVaultReadinessReceipt(
            self._vault_id,
            self._identity.account_sid,
            self._identity.service_sid,
            self._scope,
            dacl_hash,
            "service-sid-dacl",
            False,
            self._clock_ns(),
        )

    def _field_context(
        self,
        metadata: VaultCredentialMetadata,
        field_name: str,
    ) -> bytes:
        return b"netverify-service-vault/v1\0" + _canonical_json(
            {
                "account_sid": self._identity.account_sid,
                "credential_id": metadata.credential_id,
                "dpapi_scope": self._scope.value,
                "field_name": field_name,
                "kind": metadata.kind.value,
                "label": metadata.label,
                "public_fields": dict(metadata.public_fields),
                "service_sid": self._identity.service_sid,
                "vault_id": self._vault_id,
                "version": metadata.version,
            }
        )

    def _protect(self, plaintext: bytes, *, context: bytes) -> WrappedSecret:
        if self._scope is ServiceVaultDpapiScope.CURRENT_USER:
            return protect_secret_current_user(
                plaintext,
                context=context,
                description="NetVerify Studio service credential",
            )
        return protect_secret_local_machine(
            plaintext,
            context=context,
            description="NetVerify Studio service credential",
        )

    def _unprotect(self, wrapped: WrappedSecret, *, context: bytes) -> bytes:
        if self._scope is ServiceVaultDpapiScope.CURRENT_USER:
            return unprotect_secret_current_user(wrapped, context=context)
        return unprotect_secret_local_machine(wrapped, context=context)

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
                _string(self._id_factory(), "audit ID"),
                _string(credential_id, "credential ID"),
                credential_version,
                self._identity.account_sid,
                purpose.value,
                outcome,
                reason_code,
                self._clock_ns(),
            )
            path = self._audit_root / f"{_name_hash(record.audit_id)}.json"
            if not _durable_create(path, _canonical_json(record.to_dict())):
                raise ValueError("audit ID conflict")
        except Exception as cause:
            raise ServiceVaultError(
                "SERVICE_VAULT_AUDIT_FAILED",
                "service credential access audit could not be committed",
            ) from cause


def _validate_contract(
    kind: CredentialKind,
    public_names: set[str],
    secret_names: set[str],
) -> None:
    expected_public, allowed_secret_sets, _ = _FIELD_CONTRACTS[kind]
    if public_names != expected_public or frozenset(secret_names) not in allowed_secret_sets:
        raise ValueError("credential fields do not match the credential kind")


def _public_fields(value: object) -> dict[str, str]:
    if not isinstance(value, Mapping):
        raise TypeError("public fields must be a mapping")
    result = {}
    for key, item in value.items():
        result[_string(key, "public field name")] = _string(item, "public field value")
    return result


def _service_root(value: Path | str, *, require_existing: bool) -> Path:
    root = Path(value)
    if not root.is_absolute():
        raise ValueError("service vault root must be absolute")
    if require_existing:
        if not root.is_dir():
            raise ServiceVaultError(
                "SERVICE_VAULT_PREPROVISION_REQUIRED",
                "LocalMachine service vault root must be pre-provisioned",
            )
    else:
        root.mkdir(parents=True, exist_ok=True)
    return root.resolve(strict=True)


def _child_directory(root: Path, name: str) -> Path:
    child = root / name
    child.mkdir(exist_ok=True)
    resolved = child.resolve(strict=True)
    try:
        resolved.relative_to(root)
    except ValueError as cause:
        raise ServiceVaultError(
            "SERVICE_VAULT_PATH_INVALID",
            "service vault path escapes its root",
        ) from cause
    if not resolved.is_dir():
        raise ServiceVaultError(
            "SERVICE_VAULT_PATH_INVALID",
            "service vault child path is not a directory",
        )
    return resolved


def _durable_create(path: Path, payload: bytes) -> bool:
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
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
    except Exception:
        if descriptor >= 0:
            os.close(descriptor)
        path.unlink(missing_ok=True)
        raise
    return True


def _durable_write_existing(path: Path, payload: bytes) -> None:
    with path.open("r+b", buffering=0) as stream:
        if stream.read(1):
            raise ServiceVaultError(
                "SERVICE_VAULT_HEADER_CONFLICT",
                "pre-provisioned service vault metadata is no longer empty",
            )
        stream.seek(0)
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())


def _canonical_json(value: object) -> bytes:
    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
    except (TypeError, ValueError) as cause:
        raise ServiceVaultError(
            "SERVICE_VAULT_RECORD_INVALID",
            "service vault record is not canonical JSON",
        ) from cause


def _json_object(payload: bytes, label: str) -> dict[str, object]:
    try:
        value = json.loads(payload)
    except (UnicodeError, json.JSONDecodeError) as cause:
        raise ServiceVaultError(
            "SERVICE_VAULT_RECORD_INVALID",
            f"{label} is invalid",
        ) from cause
    if not isinstance(value, dict):
        raise ServiceVaultError(
            "SERVICE_VAULT_RECORD_INVALID",
            f"{label} must be an object",
        )
    return value


def _name_hash(value: str) -> str:
    return hashlib.sha256(_string(value, "identity").encode()).hexdigest()


def _reason_code(error: Exception) -> str:
    if isinstance(error, ServiceVaultError):
        return error.code
    if isinstance(error, DpapiError):
        return "SERVICE_VAULT_DECRYPT_FAILED"
    if isinstance(error, TypeError):
        return "SERVICE_VAULT_INPUT_INVALID"
    return "SERVICE_VAULT_ACCESS_DENIED"


def _text(value: object, label: str) -> None:
    if (
        not isinstance(value, str)
        or not value
        or value != value.strip()
        or len(value.encode()) > _MAX_TEXT_BYTES
    ):
        raise ValueError(f"{label} must be non-empty, trimmed, and bounded")


def _string(value: object, label: str) -> str:
    _text(value, label)
    assert isinstance(value, str)
    return value


def _sid(value: object, label: str) -> None:
    if not isinstance(value, str) or _SID.fullmatch(value) is None:
        raise ValueError(f"{label} must be a canonical Windows SID")


def _sha256(value: object, label: str) -> None:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise ValueError(f"{label} must be lowercase SHA-256")


def _positive(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{label} must be positive")
    return value


def _nonnegative(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{label} must be non-negative")
    return value
