"""POST-V1 unattended Engine service and privileged host-mutation boundary."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import sqlite3
import subprocess
import time
from collections.abc import Callable, Mapping, Sequence
from contextlib import closing
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from netverify.api import ServiceClientAcl, ServiceClientAuthority
from netverify.supply import PackageSignatureEvidence

from .package import WriterDrainReceipt, inspect_authenticode_package

_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_SID = re.compile(r"^S-1-[0-9]+(?:-[0-9]+)+$")
_MAX_TEXT_BYTES = 4096
_HOST_OPERATION_FIELDS = {
    "install_service": frozenset({"account_name", "binary_path", "service_name", "start_mode"}),
    "remove_service": frozenset({"service_name"}),
    "add_firewall_rule": frozenset(
        {
            "direction",
            "local_address",
            "local_port",
            "protocol",
            "remote_cidr",
            "rule_name",
        }
    ),
    "remove_firewall_rule": frozenset({"rule_name"}),
    "set_host_acl": frozenset({"service_sid", "sddl_sha256", "target_path"}),
    "restore_host_acl": frozenset({"sddl_sha256", "target_path"}),
}
_HOST_OPERATION_INVERSES = {
    "install_service": "remove_service",
    "remove_service": "install_service",
    "add_firewall_rule": "remove_firewall_rule",
    "remove_firewall_rule": "add_firewall_rule",
    "set_host_acl": "restore_host_acl",
    "restore_host_acl": "set_host_acl",
}


class WindowsServiceError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


class HostOperation(str, Enum):
    INSTALL_SERVICE = "install_service"
    REMOVE_SERVICE = "remove_service"
    ADD_FIREWALL_RULE = "add_firewall_rule"
    REMOVE_FIREWALL_RULE = "remove_firewall_rule"
    SET_HOST_ACL = "set_host_acl"
    RESTORE_HOST_ACL = "restore_host_acl"


class MutationPersistence(str, Enum):
    INSTALL_OWNED = "install_owned"
    LEASED = "leased"


class MutationState(str, Enum):
    PRESENT = "present"
    ABSENT = "absent"
    UNKNOWN = "unknown"


class RecoveryTrigger(str, Enum):
    TERMINATION = "termination"
    CRASH = "crash"
    REBOOT = "reboot"


class ServiceAccountKind(str, Enum):
    LOCAL_SERVICE = "local_service"
    MANAGED = "managed_service_account"
    DESIGNATED = "designated_service_account"


class ServiceVaultScope(str, Enum):
    CURRENT_USER = "CurrentUser"
    LOCAL_MACHINE = "LocalMachine"


class ServiceStartMode(str, Enum):
    AUTOMATIC = "automatic"
    DELAYED_AUTO = "delayed_auto"


class ServiceRuntimeState(str, Enum):
    STOPPED = "stopped"
    RUNNING = "running"
    DRAINING = "draining"
    CRASHED = "crashed"
    FAILED = "failed"


@dataclass(frozen=True, slots=True)
class HostOperationRequest:
    operation: HostOperation
    owner_id: str
    resource_id: str
    parameters: tuple[tuple[str, str], ...]

    def __post_init__(self) -> None:
        if not isinstance(self.operation, HostOperation):
            raise TypeError("host operation must be HostOperation")
        _text(self.owner_id, "host operation owner")
        _text(self.resource_id, "host operation resource")
        if not isinstance(self.parameters, tuple) or any(
            not isinstance(item, tuple)
            or len(item) != 2
            or not all(isinstance(value, str) for value in item)
            for item in self.parameters
        ):
            raise TypeError("host operation parameters must be string pairs")
        if self.parameters != tuple(sorted(set(self.parameters))):
            raise ValueError("host operation parameters must be unique and sorted")
        values = dict(self.parameters)
        if set(values) != _HOST_OPERATION_FIELDS[self.operation.value]:
            raise WindowsServiceError(
                "SERVICE_HELPER_OPERATION_FIELDS_INVALID",
                "elevated helper operation fields are not the exact allowlisted set",
            )
        for key, value in self.parameters:
            _text(key, "host operation parameter name")
            _text(value, "host operation parameter value")
        _validate_host_operation_values(self.operation, self.resource_id, values)

    @property
    def sha256(self) -> str:
        return hashlib.sha256(_canonical_json(self.to_dict())).hexdigest()

    def to_dict(self) -> dict[str, object]:
        return {
            "operation": self.operation.value,
            "owner_id": self.owner_id,
            "parameters": dict(self.parameters),
            "resource_id": self.resource_id,
            "schema": "netverify-host-operation/v1",
        }


@dataclass(frozen=True, slots=True)
class ElevatedHelperApproval:
    owner_id: str
    helper_sha256: str
    operation_sha256: str
    compensation_sha256: str
    issued_at_ns: int
    expires_at_ns: int
    signature_hex: str

    def __post_init__(self) -> None:
        _text(self.owner_id, "helper approval owner")
        _hash(self.helper_sha256, "helper approval binary")
        _hash(self.operation_sha256, "helper approval operation")
        _hash(self.compensation_sha256, "helper approval compensation")
        _nonnegative(self.issued_at_ns, "helper approval issued time")
        if self.expires_at_ns <= self.issued_at_ns:
            raise ValueError("helper approval expiry must follow issue time")
        if self.signature_hex:
            try:
                signature = bytes.fromhex(self.signature_hex)
            except ValueError as cause:
                raise ValueError("helper approval signature must be hex") from cause
            if len(signature) != 64:
                raise ValueError("helper approval signature must be Ed25519")

    def signed_payload(self) -> dict[str, object]:
        return {
            "compensation_sha256": self.compensation_sha256,
            "expires_at_ns": self.expires_at_ns,
            "helper_sha256": self.helper_sha256,
            "issued_at_ns": self.issued_at_ns,
            "operation_sha256": self.operation_sha256,
            "owner_id": self.owner_id,
            "schema": "netverify-elevated-helper-approval/v1",
        }


def sign_elevated_helper_approval(
    *,
    owner_id: str,
    helper_sha256: str,
    operation: HostOperationRequest,
    compensation: HostOperationRequest,
    issued_at_ns: int,
    expires_at_ns: int,
    private_key: Ed25519PrivateKey,
) -> ElevatedHelperApproval:
    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError("private_key must be Ed25519PrivateKey")
    unsigned = ElevatedHelperApproval(
        owner_id,
        helper_sha256,
        operation.sha256,
        compensation.sha256,
        issued_at_ns,
        expires_at_ns,
        "",
    )
    signature = private_key.sign(_canonical_json(unsigned.signed_payload())).hex()
    return ElevatedHelperApproval(
        unsigned.owner_id,
        unsigned.helper_sha256,
        unsigned.operation_sha256,
        unsigned.compensation_sha256,
        unsigned.issued_at_ns,
        unsigned.expires_at_ns,
        signature,
    )


@dataclass(frozen=True, slots=True)
class ElevatedMutationPlan:
    transaction_id: str
    helper_path: Path
    helper_signature: PackageSignatureEvidence
    operation: HostOperationRequest
    compensation: HostOperationRequest
    persistence: MutationPersistence
    approval: ElevatedHelperApproval

    def __post_init__(self) -> None:
        _text(self.transaction_id, "host mutation transaction")
        if not isinstance(self.helper_path, Path):
            raise TypeError("helper path must be Path")
        if not isinstance(self.helper_signature, PackageSignatureEvidence):
            raise TypeError("helper Authenticode evidence is required")
        if not isinstance(self.operation, HostOperationRequest) or not isinstance(
            self.compensation, HostOperationRequest
        ):
            raise TypeError("operation and compensation must be HostOperationRequest")
        if not isinstance(self.persistence, MutationPersistence):
            raise TypeError("mutation persistence must be MutationPersistence")
        owners = {
            self.operation.owner_id,
            self.compensation.owner_id,
            self.approval.owner_id,
        }
        if len(owners) != 1:
            raise WindowsServiceError(
                "SERVICE_HELPER_OWNER_MISMATCH",
                "operation, compensation and approval owners must match",
            )
        if self.operation.resource_id != self.compensation.resource_id:
            raise WindowsServiceError(
                "SERVICE_HELPER_RESOURCE_MISMATCH",
                "operation and compensation must target the same resource",
            )
        if (
            self.compensation.operation.value
            != _HOST_OPERATION_INVERSES[self.operation.operation.value]
        ):
            raise WindowsServiceError(
                "SERVICE_HELPER_COMPENSATION_INVALID",
                "host mutation compensation is not the exact inverse operation",
            )


@dataclass(frozen=True, slots=True)
class HelperExecutionReceipt:
    transaction_id: str
    request_sha256: str
    owner_id: str
    execution_count: int
    exit_code: int


class ElevatedHelperAdapter(Protocol):
    def execute_once(
        self,
        transaction_id: str,
        request: HostOperationRequest,
    ) -> HelperExecutionReceipt: ...

    def probe(self, request: HostOperationRequest) -> MutationState: ...

    def compensate_once(
        self,
        transaction_id: str,
        request: HostOperationRequest,
    ) -> HelperExecutionReceipt: ...


@dataclass(frozen=True, slots=True)
class HostMutationReceipt:
    transaction_id: str
    operation_sha256: str
    state: str


class ServiceHostMutationJournal:
    """Durably records compensation before a privileged host mutation."""

    def __init__(self, path: Path) -> None:
        if not isinstance(path, Path):
            raise TypeError("service journal path must be Path")
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path.resolve()
        with closing(self._connect()) as connection:
            connection.executescript(
                """
                PRAGMA journal_mode=WAL;
                PRAGMA synchronous=FULL;
                CREATE TABLE IF NOT EXISTS service_host_mutation (
                    transaction_id TEXT PRIMARY KEY,
                    owner_id TEXT NOT NULL,
                    helper_sha256 TEXT NOT NULL,
                    operation_json TEXT NOT NULL,
                    operation_sha256 TEXT NOT NULL,
                    compensation_json TEXT NOT NULL,
                    compensation_sha256 TEXT NOT NULL,
                    persistence TEXT NOT NULL,
                    state TEXT NOT NULL,
                    record_sha256 TEXT NOT NULL,
                    created_at_ns INTEGER NOT NULL,
                    updated_at_ns INTEGER NOT NULL
                );
                """
            )

    def prepare(self, plan: ElevatedMutationPlan, now_ns: int) -> None:
        operation_json = _canonical_json(plan.operation.to_dict()).decode()
        compensation_json = _canonical_json(plan.compensation.to_dict()).decode()
        record = {
            "compensation_json": compensation_json,
            "compensation_sha256": plan.compensation.sha256,
            "created_at_ns": now_ns,
            "helper_sha256": plan.approval.helper_sha256,
            "operation_json": operation_json,
            "operation_sha256": plan.operation.sha256,
            "owner_id": plan.operation.owner_id,
            "persistence": plan.persistence.value,
            "state": "PREPARED",
            "transaction_id": plan.transaction_id,
        }
        record_hash = hashlib.sha256(_canonical_json(record)).hexdigest()
        try:
            with closing(self._connect()) as connection:
                connection.execute("BEGIN IMMEDIATE")
                connection.execute(
                    """
                    INSERT INTO service_host_mutation(
                        transaction_id, owner_id, helper_sha256, operation_json,
                        operation_sha256, compensation_json, compensation_sha256,
                        persistence, state, record_sha256, created_at_ns, updated_at_ns
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'PREPARED', ?, ?, ?)
                    """,
                    (
                        plan.transaction_id,
                        plan.operation.owner_id,
                        plan.approval.helper_sha256,
                        operation_json,
                        plan.operation.sha256,
                        compensation_json,
                        plan.compensation.sha256,
                        plan.persistence.value,
                        record_hash,
                        now_ns,
                        now_ns,
                    ),
                )
                connection.commit()
        except sqlite3.IntegrityError as cause:
            raise WindowsServiceError(
                "SERVICE_HOST_MUTATION_CONFLICT",
                "host mutation transaction already exists",
            ) from cause

    def state(self, transaction_id: str) -> str:
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT state FROM service_host_mutation WHERE transaction_id = ?",
                (transaction_id,),
            ).fetchone()
        if row is None:
            raise WindowsServiceError(
                "SERVICE_HOST_MUTATION_NOT_FOUND",
                "host mutation transaction is missing",
            )
        return str(row[0])

    def mark(self, transaction_id: str, state: str, now_ns: int) -> None:
        if state not in {"APPLIED", "COMPENSATED", "NO_EFFECT"}:
            raise ValueError("host mutation journal state is invalid")
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            cursor = connection.execute(
                """
                UPDATE service_host_mutation
                SET state = ?, updated_at_ns = ?
                WHERE transaction_id = ? AND state IN ('PREPARED', 'APPLIED')
                """,
                (state, now_ns, transaction_id),
            )
            if cursor.rowcount != 1:
                connection.rollback()
                raise WindowsServiceError(
                    "SERVICE_HOST_MUTATION_STATE_CONFLICT",
                    "host mutation journal state cannot transition",
                )
            connection.commit()

    def recoverable(
        self,
        owner_id: str,
    ) -> tuple[
        tuple[
            str,
            str,
            str,
            MutationPersistence,
            HostOperationRequest,
            HostOperationRequest,
        ],
        ...,
    ]:
        with closing(self._connect()) as connection:
            rows = connection.execute(
                """
                SELECT transaction_id, state, helper_sha256, persistence,
                       operation_json, operation_sha256,
                       compensation_json, compensation_sha256,
                       owner_id, created_at_ns, record_sha256
                FROM service_host_mutation
                WHERE owner_id = ? AND (
                    state = 'PREPARED' OR
                    (state = 'APPLIED' AND persistence = 'leased')
                )
                ORDER BY created_at_ns DESC, transaction_id DESC
                """,
                (owner_id,),
            ).fetchall()
        result = []
        for row in rows:
            operation = _operation_from_json(str(row[4]))
            compensation = _operation_from_json(str(row[6]))
            immutable_record = {
                "compensation_json": str(row[6]),
                "compensation_sha256": str(row[7]),
                "created_at_ns": int(row[9]),
                "helper_sha256": str(row[2]),
                "operation_json": str(row[4]),
                "operation_sha256": str(row[5]),
                "owner_id": str(row[8]),
                "persistence": str(row[3]),
                "state": "PREPARED",
                "transaction_id": str(row[0]),
            }
            if (
                operation.sha256 != str(row[5])
                or compensation.sha256 != str(row[7])
                or hashlib.sha256(_canonical_json(immutable_record)).hexdigest() != str(row[10])
            ):
                raise WindowsServiceError(
                    "SERVICE_HOST_JOURNAL_TAMPERED",
                    "host mutation or compensation journal hash does not match",
                )
            result.append(
                (
                    str(row[0]),
                    str(row[1]),
                    str(row[2]),
                    MutationPersistence(str(row[3])),
                    operation,
                    compensation,
                )
            )
        return tuple(result)

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, isolation_level=None, timeout=5)
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA synchronous=FULL")
        return connection


def execute_elevated_host_mutation(
    plan: ElevatedMutationPlan,
    journal: ServiceHostMutationJournal,
    adapter: ElevatedHelperAdapter,
    approval_public_key: Ed25519PublicKey,
    *,
    now_ns: int | None = None,
) -> HostMutationReceipt:
    effective_now = time.time_ns() if now_ns is None else now_ns
    _verify_helper_plan(plan, approval_public_key, effective_now)
    journal.prepare(plan, effective_now)
    receipt = adapter.execute_once(plan.transaction_id, plan.operation)
    _verify_helper_receipt(receipt, plan.transaction_id, plan.operation)
    journal.mark(plan.transaction_id, "APPLIED", effective_now)
    return HostMutationReceipt(plan.transaction_id, plan.operation.sha256, "APPLIED")


def recover_elevated_host_mutations(
    journal: ServiceHostMutationJournal,
    *,
    owner_id: str,
    trigger: RecoveryTrigger,
    helper_path: Path,
    helper_signature: PackageSignatureEvidence,
    adapter: ElevatedHelperAdapter,
    now_ns: int | None = None,
) -> tuple[HostMutationReceipt, ...]:
    _text(owner_id, "host recovery owner")
    if not isinstance(trigger, RecoveryTrigger):
        raise TypeError("recovery trigger must be RecoveryTrigger")
    _verify_current_authenticode(helper_path, helper_signature)
    effective_now = time.time_ns() if now_ns is None else now_ns
    recovered = []
    for (
        transaction_id,
        state,
        helper_hash,
        _,
        operation,
        compensation,
    ) in journal.recoverable(owner_id):
        if helper_hash != helper_signature.package_sha256:
            raise WindowsServiceError(
                "SERVICE_RECOVERY_HELPER_MISMATCH",
                "recovery helper differs from the journaled signed helper",
            )
        if compensation.owner_id != owner_id:
            raise WindowsServiceError(
                "SERVICE_RECOVERY_OWNER_MISMATCH",
                "recovery may compensate only the requested owner",
            )
        if state == "PREPARED":
            observed = adapter.probe(operation)
            if observed is MutationState.ABSENT:
                journal.mark(transaction_id, "NO_EFFECT", effective_now)
                recovered.append(
                    HostMutationReceipt(transaction_id, compensation.sha256, "NO_EFFECT")
                )
                continue
            if observed is not MutationState.PRESENT:
                raise WindowsServiceError(
                    "SERVICE_RECOVERY_STATE_UNKNOWN",
                    "host mutation state is unknown and cannot be safely recovered",
                )
        receipt = adapter.compensate_once(transaction_id, compensation)
        _verify_helper_receipt(receipt, transaction_id, compensation)
        journal.mark(transaction_id, "COMPENSATED", effective_now)
        recovered.append(HostMutationReceipt(transaction_id, compensation.sha256, "COMPENSATED"))
    return tuple(recovered)


@dataclass(frozen=True, slots=True)
class ServiceIdentityPlan:
    account_kind: ServiceAccountKind
    account_name: str
    service_sid: str
    profile_loaded: bool
    requires_remote_windows_identity: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.account_kind, ServiceAccountKind):
            raise TypeError("service account kind must be ServiceAccountKind")
        _text(self.account_name, "service account name")
        _sid(self.service_sid, "service SID")
        if not isinstance(self.profile_loaded, bool) or not isinstance(
            self.requires_remote_windows_identity, bool
        ):
            raise TypeError("service identity flags must be boolean")
        if (
            self.account_kind is ServiceAccountKind.LOCAL_SERVICE
            and self.account_name.casefold() != r"nt authority\localservice".casefold()
        ):
            raise ValueError("LocalService account name is invalid")
        if (
            self.requires_remote_windows_identity
            and self.account_kind is ServiceAccountKind.LOCAL_SERVICE
        ):
            raise WindowsServiceError(
                "SERVICE_REMOTE_IDENTITY_UNAVAILABLE",
                "SMB/SSPI workloads require a managed or designated service account",
            )


@dataclass(frozen=True, slots=True)
class ServiceVaultPlan:
    scope: ServiceVaultScope
    vault_path: Path
    key_metadata_path: Path

    def __post_init__(self) -> None:
        if not isinstance(self.scope, ServiceVaultScope):
            raise TypeError("service vault scope must be ServiceVaultScope")
        if not isinstance(self.vault_path, Path) or not isinstance(self.key_metadata_path, Path):
            raise TypeError("service vault paths must be Path")
        if self.vault_path.resolve() == self.key_metadata_path.resolve():
            raise ValueError("vault and key metadata paths must be distinct")


@dataclass(frozen=True, slots=True)
class ServiceSidDaclEvidence:
    service_sid: str
    protected_from_inheritance: bool
    broad_principals_present: bool
    allowed_application_sids: tuple[str, ...]
    path_sddl_sha256: tuple[tuple[str, str], ...]

    def __post_init__(self) -> None:
        _sid(self.service_sid, "DACL service SID")
        if self.protected_from_inheritance is not True:
            raise WindowsServiceError(
                "SERVICE_VAULT_DACL_INHERITANCE_UNSAFE",
                "LocalMachine vault DACL must disable inherited application access",
            )
        if self.broad_principals_present is not False:
            raise WindowsServiceError(
                "SERVICE_VAULT_DACL_BROAD_PRINCIPAL",
                "LocalMachine vault DACL cannot grant broad application principals",
            )
        if self.allowed_application_sids != (self.service_sid,):
            raise WindowsServiceError(
                "SERVICE_VAULT_DACL_IDENTITY_MISMATCH",
                "LocalMachine vault application access must be service-SID-only",
            )
        if not self.path_sddl_sha256 or self.path_sddl_sha256 != tuple(
            sorted(set(self.path_sddl_sha256))
        ):
            raise ValueError("DACL path evidence must be unique and sorted")
        for path, digest in self.path_sddl_sha256:
            _text(path, "DACL evidence path")
            _hash(digest, "DACL SDDL hash")


class PowerShellServiceDaclInspector:
    """Read exact NTFS DACLs without mutating service vault files."""

    def inspect(
        self,
        service_sid: str,
        paths: Sequence[Path],
    ) -> ServiceSidDaclEvidence:
        _sid(service_sid, "DACL service SID")
        selected = tuple(path.resolve(strict=True) for path in paths)
        if not selected or len(selected) != len(set(selected)):
            raise ValueError("DACL inspection paths must be non-empty and unique")
        script = r"""
$serviceSid=$args[0]
$management=@('S-1-5-18','S-1-5-32-544')
$broad=@('S-1-1-0','S-1-5-11','S-1-5-32-545')
$result=@()
for($i=1;$i -lt $args.Count;$i++) {
  $path=$args[$i]
  $acl=Get-Acl -LiteralPath $path -ErrorAction Stop
  $allowed=@(
    $acl.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier]) |
      Where-Object { $_.AccessControlType -eq 'Allow' } |
      ForEach-Object { $_.IdentityReference.Value } |
      Sort-Object -Unique
  )
  $application=@($allowed | Where-Object { $_ -notin $management })
  $hasBroad=@($allowed | Where-Object { $_ -in $broad }).Count -gt 0
  $result += [ordered]@{
    path=$path
    protected=[bool]$acl.AreAccessRulesProtected
    broad=[bool]$hasBroad
    application_sids=@($application)
    sddl=$acl.Sddl
  }
}
ConvertTo-Json -InputObject @($result) -Compress -Depth 4
"""
        completed = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                script,
                service_sid,
                *(str(path) for path in selected),
            ],
            check=False,
            capture_output=True,
            timeout=15,
        )
        if completed.returncode != 0 or not completed.stdout or len(completed.stdout) > 256 * 1024:
            raise WindowsServiceError(
                "SERVICE_VAULT_DACL_INSPECTION_FAILED",
                "service vault DACL inspection failed",
            )
        try:
            payload = json.loads(completed.stdout)
        except (UnicodeError, json.JSONDecodeError) as cause:
            raise WindowsServiceError(
                "SERVICE_VAULT_DACL_INSPECTION_FAILED",
                "service vault DACL inspection returned invalid data",
            ) from cause
        if not isinstance(payload, list) or len(payload) != len(selected):
            raise WindowsServiceError(
                "SERVICE_VAULT_DACL_INSPECTION_FAILED",
                "service vault DACL inspection coverage is incomplete",
            )
        by_path: dict[str, tuple[bool, bool, tuple[str, ...], str]] = {}
        for item in payload:
            if not isinstance(item, dict) or set(item) != {
                "application_sids",
                "broad",
                "path",
                "protected",
                "sddl",
            }:
                raise WindowsServiceError(
                    "SERVICE_VAULT_DACL_INSPECTION_FAILED",
                    "service vault DACL inspection fields are invalid",
                )
            application_sids = item["application_sids"]
            if (
                not isinstance(item["path"], str)
                or not isinstance(item["protected"], bool)
                or not isinstance(item["broad"], bool)
                or not isinstance(item["sddl"], str)
                or not isinstance(application_sids, list)
                or any(not isinstance(value, str) for value in application_sids)
            ):
                raise WindowsServiceError(
                    "SERVICE_VAULT_DACL_INSPECTION_FAILED",
                    "service vault DACL principals are invalid",
                )
            by_path[str(item["path"])] = (
                item["protected"],
                item["broad"],
                tuple(sorted(set(application_sids))),
                item["sddl"],
            )
        expected_paths = {str(path) for path in selected}
        if set(by_path) != expected_paths:
            raise WindowsServiceError(
                "SERVICE_VAULT_DACL_PATH_MISMATCH",
                "service vault DACL inspection returned different paths",
            )
        protected_values = {value[0] for value in by_path.values()}
        broad_values = {value[1] for value in by_path.values()}
        application_sets = {value[2] for value in by_path.values()}
        if (
            protected_values != {True}
            or broad_values != {False}
            or application_sets != {(service_sid,)}
        ):
            raise WindowsServiceError(
                "SERVICE_VAULT_DACL_UNSAFE",
                "service vault DACL is inherited, broad, or not service-SID-only",
            )
        return ServiceSidDaclEvidence(
            service_sid,
            True,
            False,
            (service_sid,),
            tuple(
                sorted(
                    (
                        path,
                        hashlib.sha256(_validated_text(value[3], "DACL SDDL").encode()).hexdigest(),
                    )
                    for path, value in by_path.items()
                )
            ),
        )


@dataclass(frozen=True, slots=True)
class ServiceVaultReadiness:
    scope: ServiceVaultScope
    service_sid: str
    isolation_provider: str
    dpapi_isolation_claimed: bool


def validate_service_vault(
    identity: ServiceIdentityPlan,
    vault: ServiceVaultPlan,
    dacl: ServiceSidDaclEvidence | None = None,
) -> ServiceVaultReadiness:
    if vault.scope is ServiceVaultScope.CURRENT_USER:
        if not identity.profile_loaded:
            raise WindowsServiceError(
                "SERVICE_PROFILE_NOT_LOADED",
                "CurrentUser service vault requires the service identity profile",
            )
        if dacl is not None:
            raise ValueError("CurrentUser service vault does not use LocalMachine DACL evidence")
        return ServiceVaultReadiness(
            vault.scope,
            identity.service_sid,
            "dedicated-service-identity-current-user",
            True,
        )
    if dacl is None:
        raise WindowsServiceError(
            "SERVICE_VAULT_DACL_REQUIRED",
            "LocalMachine service vault requires service SID DACL evidence",
        )
    if dacl.service_sid != identity.service_sid:
        raise WindowsServiceError(
            "SERVICE_VAULT_DACL_IDENTITY_MISMATCH",
            "vault DACL evidence belongs to another service identity",
        )
    expected_paths = {
        str(vault.vault_path.resolve()),
        str(vault.key_metadata_path.resolve()),
    }
    if {item[0] for item in dacl.path_sddl_sha256} != expected_paths:
        raise WindowsServiceError(
            "SERVICE_VAULT_DACL_PATH_MISMATCH",
            "vault and wrapping-key metadata must both have exact DACL evidence",
        )
    return ServiceVaultReadiness(
        vault.scope,
        identity.service_sid,
        "service-sid-dacl",
        False,
    )


@dataclass(frozen=True, slots=True)
class ServiceApiBinding:
    bind_address: str
    port: int
    tls_server_certificate_sha256: str
    client_acl_set_sha256: str

    def __post_init__(self) -> None:
        try:
            address = ipaddress.ip_address(self.bind_address)
        except ValueError as cause:
            raise ValueError("service API bind address is invalid") from cause
        if not address.is_loopback:
            raise WindowsServiceError(
                "SERVICE_API_NON_LOOPBACK_FORBIDDEN",
                "service API must bind a fixed loopback endpoint",
            )
        if (
            isinstance(self.port, bool)
            or not isinstance(self.port, int)
            or not 1 <= self.port <= 65535
        ):
            raise ValueError("service API port is invalid")
        _hash(self.tls_server_certificate_sha256, "service API TLS certificate")
        _hash(self.client_acl_set_sha256, "service API ACL set")

    @property
    def endpoint(self) -> str:
        host = f"[{self.bind_address}]" if ":" in self.bind_address else self.bind_address
        return f"https://{host}:{self.port}"


@dataclass(frozen=True, slots=True)
class ServiceApiReadiness:
    endpoint: str
    client_acl_set_sha256: str
    client_count: int
    verified_at_ns: int


def service_client_acl_set_sha256(policies: Sequence[ServiceClientAcl]) -> str:
    selected = tuple(policies)
    if not selected:
        raise ValueError("at least one service client ACL is required")
    payload = [
        {**dict(policy.signed_payload()), "signature_hex": policy.signature_hex}
        for policy in selected
    ]
    return hashlib.sha256(_canonical_json(payload)).hexdigest()


def validate_service_api_binding(
    binding: ServiceApiBinding,
    policies: Sequence[ServiceClientAcl],
    public_key: Ed25519PublicKey,
    *,
    now_ns: int | None = None,
) -> tuple[ServiceApiReadiness, ServiceClientAuthority]:
    if not isinstance(public_key, Ed25519PublicKey):
        raise TypeError("public_key must be Ed25519PublicKey")
    selected = tuple(policies)
    effective_now = time.time_ns() if now_ns is None else now_ns
    if service_client_acl_set_sha256(selected) != binding.client_acl_set_sha256:
        raise WindowsServiceError(
            "SERVICE_API_ACL_HASH_MISMATCH",
            "service API ACL set differs from its pinned hash",
        )
    for policy in selected:
        try:
            public_key.verify(
                bytes.fromhex(policy.signature_hex),
                _canonical_json(policy.signed_payload()),
            )
            networks = tuple(
                ipaddress.ip_network(value, strict=True) for value in policy.client_cidrs
            )
        except (InvalidSignature, TypeError, ValueError) as cause:
            raise WindowsServiceError(
                "SERVICE_API_ACL_SIGNATURE_INVALID",
                "service API client ACL signature is invalid",
            ) from cause
        if (
            not networks
            or any(not network.is_loopback for network in networks)
            or not policy.actor
            or policy.actor != policy.actor.strip()
            or _SHA256.fullmatch(policy.certificate_sha256) is None
            or not policy.methods
            or any(
                method not in {"GET", "POST", "PUT", "PATCH", "DELETE"} for method in policy.methods
            )
            or not policy.path_prefixes
            or not all(path.startswith("/v1") for path in policy.path_prefixes)
            or not policy.issued_at_ns <= effective_now < policy.expires_at_ns
        ):
            raise WindowsServiceError(
                "SERVICE_API_ACL_NOT_APPLICABLE",
                "service API client ACL is expired or not loopback-scoped",
            )
    authority = ServiceClientAuthority(
        selected,
        public_key,
        clock_ns=time.time_ns if now_ns is None else lambda: effective_now,
    )
    return (
        ServiceApiReadiness(
            binding.endpoint,
            binding.client_acl_set_sha256,
            len(selected),
            effective_now,
        ),
        authority,
    )


@dataclass(frozen=True, slots=True)
class ServiceRuntimePolicy:
    start_mode: ServiceStartMode
    delayed_auto_approval_sha256: str | None
    graceful_stop_deadline_ms: int
    upgrade_drain_deadline_ms: int
    crash_window_ns: int
    max_crash_restarts: int

    def __post_init__(self) -> None:
        if not isinstance(self.start_mode, ServiceStartMode):
            raise TypeError("service start mode must be ServiceStartMode")
        if self.start_mode is ServiceStartMode.DELAYED_AUTO:
            _hash(self.delayed_auto_approval_sha256, "delayed-auto approval")
        elif self.delayed_auto_approval_sha256 is not None:
            raise ValueError("automatic start cannot carry delayed-auto approval")
        for value, label in (
            (self.graceful_stop_deadline_ms, "graceful stop deadline"),
            (self.upgrade_drain_deadline_ms, "upgrade drain deadline"),
        ):
            if (
                isinstance(value, bool)
                or not isinstance(value, int)
                or not 1_000 <= value <= 300_000
            ):
                raise ValueError(f"{label} must be between 1 and 300 seconds")
        if (
            isinstance(self.crash_window_ns, bool)
            or not isinstance(self.crash_window_ns, int)
            or self.crash_window_ns < 1_000_000_000
        ):
            raise ValueError("crash window must be at least one second")
        if (
            isinstance(self.max_crash_restarts, bool)
            or not isinstance(self.max_crash_restarts, int)
            or not 0 <= self.max_crash_restarts <= 10
        ):
            raise ValueError("crash restart maximum must be between 0 and 10")


@dataclass(frozen=True, slots=True)
class ServiceEnginePlan:
    owner_id: str
    engine_path: Path
    engine_sha256: str
    identity: ServiceIdentityPlan
    vault_readiness: ServiceVaultReadiness
    api_binding: ServiceApiBinding
    api_readiness: ServiceApiReadiness
    runtime_policy: ServiceRuntimePolicy

    def __post_init__(self) -> None:
        _text(self.owner_id, "service Engine owner")
        if not isinstance(self.engine_path, Path):
            raise TypeError("service Engine path must be Path")
        _hash(self.engine_sha256, "service Engine binary")
        if not isinstance(self.identity, ServiceIdentityPlan):
            raise TypeError("service identity plan is required")
        if not isinstance(self.vault_readiness, ServiceVaultReadiness):
            raise TypeError("service vault readiness is required")
        if not isinstance(self.api_binding, ServiceApiBinding) or not isinstance(
            self.api_readiness, ServiceApiReadiness
        ):
            raise TypeError("service API binding and readiness are required")
        if not isinstance(self.runtime_policy, ServiceRuntimePolicy):
            raise TypeError("service runtime policy is required")
        if self.vault_readiness.service_sid != self.identity.service_sid:
            raise WindowsServiceError(
                "SERVICE_VAULT_IDENTITY_MISMATCH",
                "service Engine vault belongs to another identity",
            )
        if (
            self.api_readiness.endpoint != self.api_binding.endpoint
            or self.api_readiness.client_acl_set_sha256 != self.api_binding.client_acl_set_sha256
        ):
            raise WindowsServiceError(
                "SERVICE_API_READINESS_MISMATCH",
                "service API readiness differs from its binding",
            )


@dataclass(frozen=True, slots=True)
class ServiceWriterLeaseReceipt:
    owner_id: str
    lease_id: str
    service_sid: str
    api_endpoint: str


@dataclass(frozen=True, slots=True)
class ServiceEngineStartReceipt:
    owner_id: str
    engine_instance_id: str
    pid: int
    service_sid: str
    api_endpoint: str
    tls_server_certificate_sha256: str


@dataclass(frozen=True, slots=True)
class ServiceEngineStopReceipt:
    owner_id: str
    process_stopped: bool
    graceful: bool
    open_writers: int


class ServiceEngineAdapter(Protocol):
    def acquire_writer_lease(
        self,
        plan: ServiceEnginePlan,
    ) -> ServiceWriterLeaseReceipt: ...

    def start_engine(
        self,
        plan: ServiceEnginePlan,
        lease: ServiceWriterLeaseReceipt,
    ) -> ServiceEngineStartReceipt: ...

    def drain_writers(self, owner_id: str, deadline_ms: int) -> WriterDrainReceipt: ...

    def stop_engine(self, owner_id: str, deadline_ms: int) -> ServiceEngineStopReceipt: ...

    def terminate_engine(self, owner_id: str) -> ServiceEngineStopReceipt: ...

    def release_writer_lease(
        self,
        owner_id: str,
        lease: ServiceWriterLeaseReceipt,
    ) -> None: ...


@dataclass(frozen=True, slots=True)
class ServiceRuntimeRecord:
    owner_id: str
    state: ServiceRuntimeState
    engine_instance_id: str | None
    pid: int | None
    writer_lease_id: str | None
    crash_times_ns: tuple[int, ...]
    state_version: int
    updated_at_ns: int


class ServiceRuntimeStore:
    def __init__(self, path: Path) -> None:
        if not isinstance(path, Path):
            raise TypeError("service runtime store path must be Path")
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path.resolve()
        with closing(self._connect()) as connection:
            connection.executescript(
                """
                PRAGMA journal_mode=WAL;
                PRAGMA synchronous=FULL;
                CREATE TABLE IF NOT EXISTS service_runtime (
                    owner_id TEXT PRIMARY KEY,
                    state TEXT NOT NULL,
                    engine_instance_id TEXT,
                    pid INTEGER,
                    writer_lease_id TEXT,
                    crash_times_json TEXT NOT NULL,
                    state_version INTEGER NOT NULL,
                    updated_at_ns INTEGER NOT NULL
                );
                """
            )

    def load(self, owner_id: str) -> ServiceRuntimeRecord:
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT * FROM service_runtime WHERE owner_id = ?",
                (owner_id,),
            ).fetchone()
        if row is None:
            return ServiceRuntimeRecord(
                owner_id,
                ServiceRuntimeState.STOPPED,
                None,
                None,
                None,
                (),
                0,
                0,
            )
        try:
            crashes = tuple(json.loads(str(row[5])))
            if any(isinstance(item, bool) or not isinstance(item, int) for item in crashes):
                raise ValueError
            return ServiceRuntimeRecord(
                str(row[0]),
                ServiceRuntimeState(str(row[1])),
                None if row[2] is None else str(row[2]),
                None if row[3] is None else int(row[3]),
                None if row[4] is None else str(row[4]),
                crashes,
                int(row[6]),
                int(row[7]),
            )
        except (TypeError, ValueError, json.JSONDecodeError) as cause:
            raise WindowsServiceError(
                "SERVICE_RUNTIME_STATE_INVALID",
                "durable service runtime state is invalid",
            ) from cause

    def save(self, record: ServiceRuntimeRecord, expected_version: int) -> None:
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            current = connection.execute(
                "SELECT state_version FROM service_runtime WHERE owner_id = ?",
                (record.owner_id,),
            ).fetchone()
            actual = 0 if current is None else int(current[0])
            if actual != expected_version or record.state_version != expected_version + 1:
                connection.rollback()
                raise WindowsServiceError(
                    "SERVICE_RUNTIME_STATE_CONFLICT",
                    "service runtime state version changed",
                )
            connection.execute(
                """
                INSERT INTO service_runtime(
                    owner_id, state, engine_instance_id, pid, writer_lease_id,
                    crash_times_json, state_version, updated_at_ns
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(owner_id) DO UPDATE SET
                    state=excluded.state,
                    engine_instance_id=excluded.engine_instance_id,
                    pid=excluded.pid,
                    writer_lease_id=excluded.writer_lease_id,
                    crash_times_json=excluded.crash_times_json,
                    state_version=excluded.state_version,
                    updated_at_ns=excluded.updated_at_ns
                """,
                (
                    record.owner_id,
                    record.state.value,
                    record.engine_instance_id,
                    record.pid,
                    record.writer_lease_id,
                    json.dumps(record.crash_times_ns, separators=(",", ":")),
                    record.state_version,
                    record.updated_at_ns,
                ),
            )
            connection.commit()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, isolation_level=None, timeout=5)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA synchronous=FULL")
        return connection


class ServiceRuntimeController:
    def __init__(
        self,
        plan: ServiceEnginePlan,
        store: ServiceRuntimeStore,
        adapter: ServiceEngineAdapter,
        *,
        clock_ns: Callable[[], int] = time.time_ns,
    ) -> None:
        self._plan = plan
        self._store = store
        self._adapter = adapter
        self._clock_ns = clock_ns

    def start(self) -> ServiceRuntimeRecord:
        current = self._store.load(self._plan.owner_id)
        if current.state not in {
            ServiceRuntimeState.STOPPED,
            ServiceRuntimeState.CRASHED,
        }:
            raise WindowsServiceError(
                "SERVICE_ALREADY_ACTIVE",
                "service Engine already owns or requires the workspace writer lease",
            )
        if _file_hash(self._plan.engine_path) != self._plan.engine_sha256:
            raise WindowsServiceError(
                "SERVICE_ENGINE_HASH_MISMATCH",
                "service Engine binary differs from its approved hash",
            )
        lease = self._adapter.acquire_writer_lease(self._plan)
        _verify_writer_lease(self._plan, lease)
        try:
            started = self._adapter.start_engine(self._plan, lease)
            _verify_engine_start(self._plan, lease, started)
        except BaseException:
            self._adapter.release_writer_lease(self._plan.owner_id, lease)
            raise
        now_ns = self._clock_ns()
        record = ServiceRuntimeRecord(
            self._plan.owner_id,
            ServiceRuntimeState.RUNNING,
            started.engine_instance_id,
            started.pid,
            lease.lease_id,
            current.crash_times_ns,
            current.state_version + 1,
            now_ns,
        )
        try:
            self._store.save(record, current.state_version)
        except BaseException as cause:
            stopped = self._adapter.terminate_engine(self._plan.owner_id)
            if not stopped.process_stopped:
                raise WindowsServiceError(
                    "SERVICE_START_ROLLBACK_FAILED",
                    "Engine started but durable state failed and termination failed",
                ) from cause
            self._adapter.release_writer_lease(self._plan.owner_id, lease)
            raise
        return record

    def stop(self) -> ServiceRuntimeRecord:
        return self._drain_and_stop(
            self._plan.runtime_policy.graceful_stop_deadline_ms,
        )

    def drain_for_upgrade(self) -> ServiceRuntimeRecord:
        return self._drain_and_stop(
            self._plan.runtime_policy.upgrade_drain_deadline_ms,
        )

    def record_crash(self) -> ServiceRuntimeRecord:
        current = self._store.load(self._plan.owner_id)
        if current.state is not ServiceRuntimeState.RUNNING:
            raise WindowsServiceError(
                "SERVICE_CRASH_STATE_INVALID",
                "only a running service Engine can record a crash",
            )
        now_ns = self._clock_ns()
        window_start = now_ns - self._plan.runtime_policy.crash_window_ns
        crashes = (
            *(item for item in current.crash_times_ns if item >= window_start),
            now_ns,
        )
        lease = ServiceWriterLeaseReceipt(
            current.owner_id,
            _required(current.writer_lease_id, "writer lease"),
            self._plan.identity.service_sid,
            self._plan.api_binding.endpoint,
        )
        target_state = (
            ServiceRuntimeState.CRASHED
            if len(crashes) <= self._plan.runtime_policy.max_crash_restarts
            else ServiceRuntimeState.FAILED
        )
        crashed = ServiceRuntimeRecord(
            current.owner_id,
            target_state,
            None,
            None,
            None,
            crashes,
            current.state_version + 1,
            now_ns,
        )
        self._store.save(crashed, current.state_version)
        self._adapter.release_writer_lease(self._plan.owner_id, lease)
        if target_state is ServiceRuntimeState.FAILED:
            return crashed
        return self.start()

    def _drain_and_stop(self, deadline_ms: int) -> ServiceRuntimeRecord:
        current = self._store.load(self._plan.owner_id)
        if current.state not in {
            ServiceRuntimeState.RUNNING,
            ServiceRuntimeState.DRAINING,
        }:
            raise WindowsServiceError(
                "SERVICE_NOT_RUNNING",
                "service Engine is not running",
            )
        if current.state is ServiceRuntimeState.RUNNING:
            now_ns = self._clock_ns()
            draining = ServiceRuntimeRecord(
                current.owner_id,
                ServiceRuntimeState.DRAINING,
                current.engine_instance_id,
                current.pid,
                current.writer_lease_id,
                current.crash_times_ns,
                current.state_version + 1,
                now_ns,
            )
            self._store.save(draining, current.state_version)
        else:
            draining = current
        drain = self._adapter.drain_writers(self._plan.owner_id, deadline_ms)
        if drain.owner_id != self._plan.owner_id or drain.open_writers != 0:
            raise WindowsServiceError(
                "SERVICE_DRAIN_INCOMPLETE",
                "service Engine writers did not drain before the deadline",
            )
        stopped = self._adapter.stop_engine(self._plan.owner_id, deadline_ms)
        if stopped.owner_id != self._plan.owner_id:
            raise WindowsServiceError(
                "SERVICE_STOP_OWNER_MISMATCH",
                "service stop receipt owner is invalid",
            )
        if not stopped.process_stopped:
            stopped = self._adapter.terminate_engine(self._plan.owner_id)
        if not stopped.process_stopped or stopped.open_writers != 0:
            raise WindowsServiceError(
                "SERVICE_STOP_INCOMPLETE",
                "service Engine did not stop with zero open writers",
            )
        lease = ServiceWriterLeaseReceipt(
            self._plan.owner_id,
            _required(current.writer_lease_id, "writer lease"),
            self._plan.identity.service_sid,
            self._plan.api_binding.endpoint,
        )
        self._adapter.release_writer_lease(self._plan.owner_id, lease)
        final = ServiceRuntimeRecord(
            current.owner_id,
            ServiceRuntimeState.STOPPED,
            None,
            None,
            None,
            current.crash_times_ns,
            draining.state_version + 1,
            self._clock_ns(),
        )
        self._store.save(final, draining.state_version)
        return final


def _verify_helper_plan(
    plan: ElevatedMutationPlan,
    public_key: Ed25519PublicKey,
    now_ns: int,
) -> None:
    if not isinstance(public_key, Ed25519PublicKey):
        raise TypeError("approval public key must be Ed25519PublicKey")
    _verify_current_authenticode(plan.helper_path, plan.helper_signature)
    approval = plan.approval
    if (
        approval.helper_sha256 != plan.helper_signature.package_sha256
        or approval.operation_sha256 != plan.operation.sha256
        or approval.compensation_sha256 != plan.compensation.sha256
        or not approval.issued_at_ns <= now_ns < approval.expires_at_ns
    ):
        raise WindowsServiceError(
            "SERVICE_HELPER_APPROVAL_MISMATCH",
            "helper approval does not bind the current helper and exact operation pair",
        )
    try:
        public_key.verify(
            bytes.fromhex(approval.signature_hex),
            _canonical_json(approval.signed_payload()),
        )
    except (InvalidSignature, ValueError) as cause:
        raise WindowsServiceError(
            "SERVICE_HELPER_APPROVAL_INVALID",
            "helper approval signature is invalid",
        ) from cause


def _validate_host_operation_values(
    operation: HostOperation,
    resource_id: str,
    values: Mapping[str, str],
) -> None:
    if operation in {HostOperation.INSTALL_SERVICE, HostOperation.REMOVE_SERVICE}:
        if values["service_name"] != resource_id:
            raise WindowsServiceError(
                "SERVICE_HELPER_RESOURCE_MISMATCH",
                "service operation resource must equal its exact service name",
            )
        if operation is HostOperation.INSTALL_SERVICE:
            if values["start_mode"] not in {"automatic", "delayed-auto"}:
                raise WindowsServiceError(
                    "SERVICE_HELPER_START_MODE_INVALID",
                    "service helper start mode is not allowlisted",
                )
            if not Path(values["binary_path"]).is_absolute():
                raise WindowsServiceError(
                    "SERVICE_HELPER_PATH_INVALID",
                    "service binary path must be absolute",
                )
        return
    if operation in {
        HostOperation.ADD_FIREWALL_RULE,
        HostOperation.REMOVE_FIREWALL_RULE,
    }:
        if values["rule_name"] != resource_id:
            raise WindowsServiceError(
                "SERVICE_HELPER_RESOURCE_MISMATCH",
                "firewall operation resource must equal its exact rule name",
            )
        if operation is HostOperation.ADD_FIREWALL_RULE:
            try:
                ipaddress.ip_address(values["local_address"])
                ipaddress.ip_network(values["remote_cidr"], strict=True)
                port = int(values["local_port"])
            except ValueError as cause:
                raise WindowsServiceError(
                    "SERVICE_HELPER_FIREWALL_SCOPE_INVALID",
                    "firewall helper scope is invalid",
                ) from cause
            if (
                values["direction"] not in {"inbound", "outbound"}
                or values["protocol"] not in {"tcp", "udp"}
                or not 1 <= port <= 65_535
                or str(port) != values["local_port"]
            ):
                raise WindowsServiceError(
                    "SERVICE_HELPER_FIREWALL_SCOPE_INVALID",
                    "firewall helper scope is outside the exact allowlist",
                )
        return
    if values["target_path"] != resource_id or not Path(values["target_path"]).is_absolute():
        raise WindowsServiceError(
            "SERVICE_HELPER_PATH_INVALID",
            "ACL operation resource must equal its absolute target path",
        )
    _hash(values["sddl_sha256"], "host ACL SDDL")
    if operation is HostOperation.SET_HOST_ACL:
        _sid(values["service_sid"], "host ACL service SID")


def _verify_current_authenticode(
    path: Path,
    expected: PackageSignatureEvidence,
) -> None:
    if _file_hash(path) != expected.package_sha256:
        raise WindowsServiceError(
            "SERVICE_HELPER_HASH_MISMATCH",
            "elevated helper differs from its approved binary hash",
        )
    actual = inspect_authenticode_package(path)
    stable_fields = (
        "package_sha256",
        "signature_receipt_sha256",
        "publisher",
        "certificate_thumbprint_sha256",
        "verification_provider",
        "status",
    )
    if any(getattr(actual, field) != getattr(expected, field) for field in stable_fields):
        raise WindowsServiceError(
            "SERVICE_HELPER_SIGNATURE_MISMATCH",
            "current helper Authenticode evidence differs from approval evidence",
        )


def _verify_helper_receipt(
    receipt: HelperExecutionReceipt,
    transaction_id: str,
    request: HostOperationRequest,
) -> None:
    if (
        not isinstance(receipt, HelperExecutionReceipt)
        or receipt.transaction_id != transaction_id
        or receipt.request_sha256 != request.sha256
        or receipt.owner_id != request.owner_id
        or receipt.execution_count != 1
        or receipt.exit_code != 0
    ):
        raise WindowsServiceError(
            "SERVICE_HELPER_EXECUTION_INVALID",
            "one-shot helper did not execute the exact operation successfully once",
        )


def _verify_writer_lease(
    plan: ServiceEnginePlan,
    lease: ServiceWriterLeaseReceipt,
) -> None:
    if (
        not isinstance(lease, ServiceWriterLeaseReceipt)
        or lease.owner_id != plan.owner_id
        or lease.service_sid != plan.identity.service_sid
        or lease.api_endpoint != plan.api_binding.endpoint
    ):
        raise WindowsServiceError(
            "SERVICE_WRITER_LEASE_MISMATCH",
            "workspace writer lease does not bind the service identity and API",
        )
    _text(lease.lease_id, "service writer lease")


def _verify_engine_start(
    plan: ServiceEnginePlan,
    lease: ServiceWriterLeaseReceipt,
    receipt: ServiceEngineStartReceipt,
) -> None:
    if (
        not isinstance(receipt, ServiceEngineStartReceipt)
        or receipt.owner_id != plan.owner_id
        or receipt.service_sid != plan.identity.service_sid
        or receipt.api_endpoint != plan.api_binding.endpoint
        or receipt.tls_server_certificate_sha256 != plan.api_binding.tls_server_certificate_sha256
        or isinstance(receipt.pid, bool)
        or not isinstance(receipt.pid, int)
        or receipt.pid < 1
    ):
        raise WindowsServiceError(
            "SERVICE_ENGINE_START_MISMATCH",
            "Engine start receipt differs from service identity/API plan",
        )
    _text(receipt.engine_instance_id, "Engine instance ID")
    _text(lease.lease_id, "service writer lease")


def _operation_from_json(value: str) -> HostOperationRequest:
    try:
        payload = json.loads(value)
        if not isinstance(payload, dict) or set(payload) != {
            "operation",
            "owner_id",
            "parameters",
            "resource_id",
            "schema",
        }:
            raise ValueError
        if payload["schema"] != "netverify-host-operation/v1" or not isinstance(
            payload["parameters"], dict
        ):
            raise ValueError
        return HostOperationRequest(
            HostOperation(payload["operation"]),
            payload["owner_id"],
            payload["resource_id"],
            tuple(sorted(payload["parameters"].items())),
        )
    except (TypeError, ValueError, json.JSONDecodeError) as cause:
        raise WindowsServiceError(
            "SERVICE_HOST_JOURNAL_INVALID",
            "host compensation journal operation is invalid",
        ) from cause


def _canonical_json(value: object) -> bytes:
    try:
        return json.dumps(
            value,
            allow_nan=False,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode()
    except (TypeError, ValueError) as cause:
        raise WindowsServiceError(
            "SERVICE_CANONICAL_JSON_INVALID",
            "service value is not canonical JSON",
        ) from cause


def _file_hash(path: Path) -> str:
    target = path.resolve()
    if not target.is_file():
        raise WindowsServiceError("SERVICE_FILE_MISSING", "service file is missing")
    digest = hashlib.sha256()
    with target.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _required(value: str | None, label: str) -> str:
    if value is None:
        raise WindowsServiceError(
            "SERVICE_RUNTIME_STATE_INVALID",
            f"{label} is missing from service runtime state",
        )
    return value


def _validated_text(value: object, label: str) -> str:
    _text(value, label)
    assert isinstance(value, str)
    return value


def _text(value: object, label: str) -> None:
    if (
        not isinstance(value, str)
        or not value
        or value != value.strip()
        or len(value.encode()) > _MAX_TEXT_BYTES
    ):
        raise ValueError(f"{label} must be non-empty, trimmed, and bounded")


def _hash(value: object, label: str) -> None:
    if not isinstance(value, str) or _SHA256.fullmatch(value) is None:
        raise ValueError(f"{label} must be lowercase SHA-256")


def _sid(value: object, label: str) -> None:
    if not isinstance(value, str) or _SID.fullmatch(value) is None:
        raise ValueError(f"{label} must be a canonical Windows SID")


def _nonnegative(value: object, label: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{label} must be non-negative")
