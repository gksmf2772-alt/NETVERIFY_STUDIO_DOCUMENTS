from __future__ import annotations

import asyncio
import itertools
import json
import os
import tempfile
import unittest
from pathlib import Path

from netverify.netconf.asyncssh_transport import (
    NetconfPasswordCredential,
    NetconfPrivateKeyCredential,
)
from netverify.netconf.vault_resolver import InteractiveVaultNetconfCredentialResolver
from netverify.security import (
    CredentialKind,
    InteractiveCredentialVault,
    InteractiveVaultError,
    SecretValue,
    VaultAccessPurpose,
    current_user_sid,
)

_CANARY = b"interactive-vault-canary-password"
_NOW_NS = 1_720_600_000_000_000_000


def _ids(prefix: str):
    counter = itertools.count(1)
    return lambda: f"{prefix}-{next(counter):04d}"


def _vault(root: Path, *, id_factory=None) -> InteractiveCredentialVault:
    return InteractiveCredentialVault(
        root,
        id_factory=id_factory or _ids("audit"),
        clock_ns=lambda: _NOW_NS,
    )


@unittest.skipUnless(os.name == "nt", "Windows DPAPI vault test")
class InteractiveCredentialVaultTests(unittest.TestCase):
    def test_password_create_reopen_resolve_and_disk_canary_scan(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            password = SecretValue(_CANARY)
            metadata = _vault(root).create(
                "credential-netconf-password",
                kind=CredentialKind.NETCONF_PASSWORD,
                label="Lab NETCONF password",
                public_fields={"username": "operator"},
                secret_fields={"password": password},
            )
            self.assertEqual(password.reveal_bytes(), b"\0" * len(_CANARY))
            self.assertEqual(metadata.version, 1)

            reopened = _vault(root, id_factory=_ids("reopened-audit"))
            resolved = reopened.resolve(
                metadata.credential_id,
                purpose=VaultAccessPurpose.NETCONF_AUTH,
            )
            secret = resolved.take_secret("password")
            try:
                self.assertEqual(secret.reveal_bytes(), _CANARY)
            finally:
                secret.clear()
                resolved.clear()

            self.assertEqual(reopened.get_metadata(metadata.credential_id), metadata)
            self.assertEqual(len(reopened.list_access_audits()), 1)
            self.assertTrue(
                all(_CANARY not in path.read_bytes() for path in root.rglob("*") if path.is_file())
            )

    def test_rotation_is_cas_bound_and_delete_appends_tombstone(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            vault = _vault(root)
            first = SecretValue(b"first-secret")
            vault.create(
                "credential-rotate",
                kind=CredentialKind.NETCONF_PASSWORD,
                label="Rotating credential",
                public_fields={"username": "operator"},
                secret_fields={"password": first},
            )
            second = SecretValue(b"second-secret")
            metadata = vault.rotate(
                "credential-rotate",
                kind=CredentialKind.NETCONF_PASSWORD,
                label="Rotating credential",
                public_fields={"username": "operator"},
                secret_fields={"password": second},
                expected_version=1,
            )
            self.assertEqual(metadata.version, 2)
            stale = SecretValue(b"stale-secret")
            with self.assertRaises(InteractiveVaultError) as captured:
                vault.rotate(
                    "credential-rotate",
                    kind=CredentialKind.NETCONF_PASSWORD,
                    label="Rotating credential",
                    public_fields={"username": "operator"},
                    secret_fields={"password": stale},
                    expected_version=1,
                )
            self.assertEqual(captured.exception.code, "VAULT_VERSION_CONFLICT")
            self.assertEqual(stale.reveal_bytes(), b"\0" * len(b"stale-secret"))

            resolved = vault.resolve(
                "credential-rotate",
                purpose=VaultAccessPurpose.NETCONF_AUTH,
            )
            current = resolved.take_secret("password")
            try:
                self.assertEqual(current.reveal_bytes(), b"second-secret")
            finally:
                current.clear()
                resolved.clear()

            vault.delete("credential-rotate", expected_version=2)
            with self.assertRaises(InteractiveVaultError) as missing:
                vault.get_metadata("credential-rotate")
            self.assertEqual(missing.exception.code, "VAULT_CREDENTIAL_NOT_FOUND")
            versions = tuple((root / "credentials").rglob("*.json"))
            self.assertEqual(len(versions), 3)

    def test_owner_identity_and_purpose_are_checked_before_secret_release(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            vault = _vault(root)
            vault.create(
                "credential-community",
                kind=CredentialKind.SNMP_COMMUNITY,
                label="Lab community",
                public_fields={},
                secret_fields={"community": SecretValue(_CANARY)},
            )

            with self.assertRaises(InteractiveVaultError) as purpose_error:
                vault.resolve(
                    "credential-community",
                    purpose=VaultAccessPurpose.NETCONF_AUTH,
                )
            self.assertEqual(purpose_error.exception.code, "VAULT_PURPOSE_MISMATCH")
            self.assertEqual(vault.list_access_audits()[-1].outcome, "DENIED")

            different_sid = current_user_sid() + "-fixture-other-user"
            with self.assertRaises(InteractiveVaultError) as owner_error:
                InteractiveCredentialVault(
                    root,
                    identity_provider=lambda: different_sid,
                    clock_ns=lambda: _NOW_NS,
                )
            self.assertEqual(owner_error.exception.code, "VAULT_OWNER_MISMATCH")

    def test_public_metadata_and_protected_value_tampering_fail_closed(self) -> None:
        for mutation in ("username", "protected"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve()
                vault = _vault(root)
                vault.create(
                    "credential-tamper",
                    kind=CredentialKind.NETCONF_PASSWORD,
                    label="Tamper fixture",
                    public_fields={"username": "operator"},
                    secret_fields={"password": SecretValue(_CANARY)},
                )
                record_path = next((root / "credentials").rglob("*.json"))
                record = json.loads(record_path.read_bytes())
                if mutation == "username":
                    record["public_fields"]["username"] = "changed-operator"
                else:
                    encoded = record["protected_fields"]["password"]["protected_value_b64"]
                    record["protected_fields"]["password"]["protected_value_b64"] = (
                        "A" if encoded[0] != "A" else "B"
                    ) + encoded[1:]
                record_path.write_bytes(
                    json.dumps(
                        record,
                        ensure_ascii=False,
                        separators=(",", ":"),
                        sort_keys=True,
                    ).encode("utf-8")
                )

                with self.assertRaises(InteractiveVaultError) as captured:
                    vault.resolve(
                        "credential-tamper",
                        purpose=VaultAccessPurpose.NETCONF_AUTH,
                    )
                self.assertEqual(captured.exception.code, "VAULT_DECRYPT_FAILED")
                self.assertNotIn(_CANARY.decode(), str(captured.exception))

    def test_audit_collision_prevents_second_secret_return(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            vault = _vault(root, id_factory=lambda: "fixed-audit-id")
            vault.create(
                "credential-audit",
                kind=CredentialKind.API_TOKEN,
                label="API token",
                public_fields={},
                secret_fields={"token": SecretValue(_CANARY)},
            )
            first = vault.resolve(
                "credential-audit",
                purpose=VaultAccessPurpose.API_AUTH,
            )
            first.clear()

            with self.assertRaises(InteractiveVaultError) as captured:
                vault.resolve(
                    "credential-audit",
                    purpose=VaultAccessPurpose.API_AUTH,
                )
            self.assertEqual(captured.exception.code, "VAULT_AUDIT_FAILED")

    def test_netconf_resolver_transfers_password_and_private_key_ownership(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            vault = _vault(root)
            vault.create(
                "netconf-password",
                kind=CredentialKind.NETCONF_PASSWORD,
                label="Password",
                public_fields={"username": "operator"},
                secret_fields={"password": SecretValue(_CANARY)},
            )
            vault.create(
                "netconf-key",
                kind=CredentialKind.NETCONF_PRIVATE_KEY,
                label="Private key",
                public_fields={"username": "key-operator"},
                secret_fields={
                    "private_key": SecretValue(b"private-key-canary"),
                    "passphrase": SecretValue(b"passphrase-canary"),
                },
            )
            resolver = InteractiveVaultNetconfCredentialResolver(vault)

            password = asyncio.run(resolver.resolve("netconf-password"))
            self.assertIsInstance(password, NetconfPasswordCredential)
            self.assertEqual(password.username, "operator")
            self.assertEqual(password.password.reveal_bytes(), _CANARY)
            password.clear()

            private_key = asyncio.run(resolver.resolve("netconf-key"))
            self.assertIsInstance(private_key, NetconfPrivateKeyCredential)
            self.assertEqual(private_key.username, "key-operator")
            self.assertEqual(private_key.private_key.reveal_bytes(), b"private-key-canary")
            self.assertEqual(private_key.passphrase.reveal_bytes(), b"passphrase-canary")
            private_key.clear()


if __name__ == "__main__":
    unittest.main()
