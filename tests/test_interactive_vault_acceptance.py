from __future__ import annotations

import ctypes
import os
import tempfile
import unittest
from ctypes import wintypes
from pathlib import Path

from netverify.security import (
    CredentialKind,
    InteractiveCredentialVault,
    InteractiveVaultError,
    SecretValue,
    VaultAccessPurpose,
    current_user_sid,
)

_OTHER_USER_NAME = os.environ.get("NETVERIFY_TEST_OTHER_LOCAL_USER")
_OTHER_USER_PASSWORD = os.environ.get("NETVERIFY_TEST_OTHER_LOCAL_PASSWORD")


@unittest.skipUnless(os.name == "nt", "Windows DPAPI vault acceptance")
class InteractiveVaultAcceptanceTests(unittest.TestCase):
    def test_same_logged_in_user_reopens_and_resolves_current_user_vault(self) -> None:
        canary = b"interactive-vault-acceptance-canary"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            vault = InteractiveCredentialVault(root)
            vault.create(
                "acceptance-password",
                kind=CredentialKind.NETCONF_PASSWORD,
                label="Acceptance credential",
                public_fields={"username": "acceptance-user"},
                secret_fields={"password": SecretValue(canary)},
            )

            reopened = InteractiveCredentialVault(root)
            resolved = reopened.resolve(
                "acceptance-password",
                purpose=VaultAccessPurpose.NETCONF_AUTH,
            )
            password = resolved.take_secret("password")
            try:
                self.assertEqual(password.reveal_bytes(), canary)
                self.assertEqual(reopened.owner_sid, current_user_sid())
            finally:
                password.clear()
                resolved.clear()
            self.assertTrue(
                all(canary not in path.read_bytes() for path in root.rglob("*") if path.is_file())
            )

    @unittest.skipUnless(
        _OTHER_USER_NAME and _OTHER_USER_PASSWORD,
        "set NETVERIFY_TEST_OTHER_LOCAL_USER/PASSWORD for cross-user acceptance",
    )
    def test_actual_other_local_user_is_rejected_by_owner_sid(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            owner_sid = current_user_sid()
            InteractiveCredentialVault(root).create(
                "cross-user-password",
                kind=CredentialKind.NETCONF_PASSWORD,
                label="Cross-user fixture",
                public_fields={"username": "operator"},
                secret_fields={"password": SecretValue(b"cross-user-canary")},
            )
            token = self._logon_other_user()
            advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            advapi32.ImpersonateLoggedOnUser.argtypes = [wintypes.HANDLE]
            advapi32.ImpersonateLoggedOnUser.restype = wintypes.BOOL
            advapi32.RevertToSelf.restype = wintypes.BOOL
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel32.CloseHandle.restype = wintypes.BOOL
            try:
                self.assertTrue(advapi32.ImpersonateLoggedOnUser(token))
                self.assertNotEqual(current_user_sid(), owner_sid)
                with self.assertRaises(InteractiveVaultError) as captured:
                    InteractiveCredentialVault(root)
                self.assertEqual(captured.exception.code, "VAULT_OWNER_MISMATCH")
            finally:
                advapi32.RevertToSelf()
                kernel32.CloseHandle(token)

    def _logon_other_user(self):
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        advapi32.LogonUserW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.LPCWSTR,
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.HANDLE),
        ]
        advapi32.LogonUserW.restype = wintypes.BOOL
        token = wintypes.HANDLE()
        if not advapi32.LogonUserW(
            _OTHER_USER_NAME,
            ".",
            _OTHER_USER_PASSWORD,
            2,
            0,
            ctypes.byref(token),
        ):
            self.fail(f"LogonUserW failed with Windows error {ctypes.get_last_error()}")
        return token


if __name__ == "__main__":
    unittest.main()
