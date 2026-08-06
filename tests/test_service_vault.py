from __future__ import annotations

import asyncio
import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from netverify.netconf import ServiceVaultNetconfCredentialResolver
from netverify.security import (
    CredentialKind,
    DpapiContextMismatch,
    RemoteWindowsIdentityUse,
    SecretValue,
    ServiceCredentialVault,
    ServiceVaultAccountKind,
    ServiceVaultDpapiScope,
    ServiceVaultError,
    ServiceVaultIdentity,
    VaultAccessPurpose,
    current_user_sid,
    protect_secret_local_machine,
    unprotect_secret_local_machine,
    unwrap_data_key_local_machine,
    wrap_data_key_local_machine,
)

_CANARY = b"service-vault-canary-secret"
_SERVICE_SID = "S-1-5-80-1234-5678"


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


class _DaclInspector:
    def __init__(self) -> None:
        self.safe = True
        self.calls = 0

    def inspect(self, service_sid: str, paths: tuple[Path, ...]):
        self.calls += 1
        return SimpleNamespace(
            service_sid=service_sid,
            protected_from_inheritance=True,
            broad_principals_present=not self.safe,
            allowed_application_sids=(service_sid,),
            path_sddl_sha256=tuple(
                sorted((str(path.resolve()), _hash(str(path.resolve()))) for path in paths)
            ),
        )


@unittest.skipUnless(os.name == "nt", "Windows DPAPI service vault test")
class ServiceCredentialVaultTest(unittest.TestCase):
    def test_current_user_service_identity_rotation_audit_and_remote_gate(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            account_sid = current_user_sid()
            identity = ServiceVaultIdentity(
                ServiceVaultAccountKind.MANAGED,
                r"DOMAIN\nvs$",
                account_sid,
                _SERVICE_SID,
                True,
            )
            vault = ServiceCredentialVault(
                root / "current-user",
                identity,
                clock_ns=lambda: 100,
                id_factory=iter(("audit-1", "audit-2")).__next__,
            )
            first = SecretValue(_CANARY)
            created = vault.create(
                "netconf-service",
                kind=CredentialKind.NETCONF_PASSWORD,
                label="Service NETCONF",
                public_fields={"username": "operator"},
                secret_fields={"password": first},
            )
            self.assertEqual(first.reveal_bytes(), b"\0" * len(_CANARY))
            rotated_secret = SecretValue(b"rotated-service-secret")
            rotated = vault.rotate(
                created.credential_id,
                kind=created.kind,
                label=created.label,
                public_fields=created.public_fields,
                secret_fields={"password": rotated_secret},
                expected_version=1,
            )
            self.assertEqual(rotated.version, 2)

            reopened = ServiceCredentialVault(
                root / "current-user",
                identity,
                clock_ns=lambda: 110,
                id_factory=iter(("audit-3", "audit-4")).__next__,
            )
            resolved = reopened.resolve(
                created.credential_id,
                purpose=VaultAccessPurpose.NETCONF_AUTH,
            )
            password = resolved.take_secret("password")
            try:
                self.assertEqual(password.reveal_bytes(), b"rotated-service-secret")
            finally:
                password.clear()
                resolved.clear()
            self.assertEqual(reopened.list_access_audits()[-1].outcome, "ALLOWED")
            netconf_credential = asyncio.run(
                ServiceVaultNetconfCredentialResolver(reopened).resolve(created.credential_id)
            )
            try:
                self.assertEqual(netconf_credential.username, "operator")
                self.assertEqual(
                    netconf_credential.password.reveal_bytes(),
                    b"rotated-service-secret",
                )
            finally:
                netconf_credential.clear()
            self.assertTrue(
                all(
                    _CANARY not in path.read_bytes()
                    for path in (root / "current-user").rglob("*")
                    if path.is_file()
                )
            )

            local_service = ServiceCredentialVault(
                root / "local-service",
                ServiceVaultIdentity(
                    ServiceVaultAccountKind.LOCAL_SERVICE,
                    r"NT AUTHORITY\LocalService",
                    account_sid,
                    _SERVICE_SID,
                    True,
                ),
                clock_ns=lambda: 120,
            )
            with self.assertRaises(ServiceVaultError) as remote:
                local_service.preflight_remote_identity(RemoteWindowsIdentityUse.SMB)
            self.assertEqual(
                remote.exception.code,
                "SERVICE_VAULT_REMOTE_IDENTITY_UNAVAILABLE",
            )
            self.assertTrue(
                reopened.preflight_remote_identity(RemoteWindowsIdentityUse.SSPI).supported
            )

    def test_local_machine_requires_service_sid_dacl_and_effective_account(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve() / "machine"
            root.mkdir()
            (root / "service-vault.json").touch()
            account_sid = current_user_sid()
            identity = ServiceVaultIdentity(
                ServiceVaultAccountKind.DESIGNATED,
                r"DOMAIN\nvs-service",
                account_sid,
                _SERVICE_SID,
                True,
            )
            inspector = _DaclInspector()
            vault = ServiceCredentialVault(
                root,
                identity,
                scope=ServiceVaultDpapiScope.LOCAL_MACHINE,
                dacl_inspector=inspector,
                clock_ns=lambda: 200,
                id_factory=lambda: "machine-audit",
            )
            readiness = vault.readiness()
            self.assertFalse(readiness.dpapi_service_isolation_claimed)
            self.assertEqual(readiness.isolation_provider, "service-sid-dacl")
            vault.create(
                "snmp-service",
                kind=CredentialKind.SNMP_COMMUNITY,
                label="Service community",
                public_fields={},
                secret_fields={"community": SecretValue(_CANARY)},
            )
            resolved = vault.resolve(
                "snmp-service",
                purpose=VaultAccessPurpose.SNMP_AUTH,
            )
            community = resolved.take_secret("community")
            try:
                self.assertEqual(community.reveal_bytes(), _CANARY)
            finally:
                community.clear()
                resolved.clear()
            self.assertGreaterEqual(inspector.calls, 4)

            inspector.safe = False
            with self.assertRaises(ServiceVaultError) as unsafe:
                vault.get_metadata("snmp-service")
            self.assertEqual(unsafe.exception.code, "SERVICE_VAULT_DACL_UNSAFE")

            with self.assertRaises(ServiceVaultError) as identity_error:
                ServiceCredentialVault(
                    root,
                    identity,
                    scope=ServiceVaultDpapiScope.LOCAL_MACHINE,
                    dacl_inspector=_DaclInspector(),
                    identity_provider=lambda: account_sid + "-999",
                )
            self.assertEqual(
                identity_error.exception.code,
                "SERVICE_VAULT_ACCOUNT_MISMATCH",
            )

    def test_local_machine_dpapi_context_and_key_round_trip(self) -> None:
        context = b"service-vault-local-machine-context"
        wrapped = protect_secret_local_machine(_CANARY, context=context)
        self.assertEqual(wrapped.scope, "LocalMachine")
        self.assertEqual(unprotect_secret_local_machine(wrapped, context=context), _CANARY)
        with self.assertRaises(DpapiContextMismatch):
            unprotect_secret_local_machine(wrapped, context=context + b"-changed")

        data_key = bytes(range(32))
        wrapped_key = wrap_data_key_local_machine(data_key, context=context)
        self.assertEqual(
            unwrap_data_key_local_machine(wrapped_key, context=context),
            data_key,
        )


if __name__ == "__main__":
    unittest.main()
