from __future__ import annotations

import os
import tempfile
import time
import unittest
from pathlib import Path

from PySide6.QtWidgets import QApplication

from netverify.security import (
    InteractiveCredentialVault,
    InteractiveVaultError,
    VaultAccessPurpose,
)
from netverify.ui.app import build_workbench_window
from netverify.ui.tokens import apply_theme, load_design_tokens
from netverify.workbench import (
    CredentialWorkbenchService,
    WorkbenchRuntime,
    WorkbenchRuntimeConfig,
    WorkbenchServiceError,
)


@unittest.skipUnless(os.name == "nt", "CurrentUser DPAPI Vault requires Windows")
class CredentialWorkbenchServiceTests(unittest.TestCase):
    def test_actual_dpapi_create_rotate_resolve_audit_and_delete(self) -> None:
        with tempfile.TemporaryDirectory(dir=".codex-tmp") as directory:
            vault = InteractiveCredentialVault(Path(directory).resolve())
            service = CredentialWorkbenchService(vault)
            first_secret = "vault-first-secret-canary"
            created = service.create(
                {
                    "kind": "NETCONF_PASSWORD",
                    "label": "Lab router",
                    "username": "operator",
                    "password": first_secret,
                }
            )
            serialized = str(created) + str(service.list_credentials())
            self.assertNotIn(first_secret, serialized)
            self.assertFalse(created["secret_returned"])
            self.assertEqual(created["version"], 1)

            second_secret = "vault-second-secret-canary"
            rotated = service.rotate(
                str(created["credential_id"]),
                {
                    "expected_version": 1,
                    "kind": "NETCONF_PASSWORD",
                    "label": "Lab router",
                    "username": "operator",
                    "password": second_secret,
                },
            )
            self.assertEqual(rotated["credential_id"], created["credential_id"])
            self.assertEqual(rotated["version"], 2)
            with self.assertRaises(WorkbenchServiceError) as stale:
                service.rotate(
                    str(created["credential_id"]),
                    {
                        "expected_version": 1,
                        "kind": "NETCONF_PASSWORD",
                        "label": "Lab router",
                        "username": "operator",
                        "password": "stale-secret",
                    },
                )
            self.assertEqual(stale.exception.code, "VAULT_VERSION_CONFLICT")
            self.assertEqual(stale.exception.status, 409)

            resolved = vault.resolve(
                str(created["credential_id"]), purpose=VaultAccessPurpose.NETCONF_AUTH
            )
            secret = resolved.take_secret("password")
            try:
                self.assertEqual(secret.reveal_bytes().decode("utf-8"), second_secret)
            finally:
                secret.clear()
                resolved.clear()
            audits = service.list_access_audits()
            self.assertEqual(len(audits), 1)
            self.assertEqual(audits[0]["outcome"], "ALLOWED")
            self.assertEqual(audits[0]["actor_scope"], "CURRENT_WINDOWS_USER")
            self.assertNotIn(second_secret, str(audits))

            with self.assertRaises(WorkbenchServiceError) as unconfirmed:
                service.delete(
                    str(created["credential_id"]),
                    expected_version=2,
                    confirmed=False,
                )
            self.assertEqual(
                unconfirmed.exception.code, "VAULT_DELETE_CONFIRMATION_REQUIRED"
            )
            deletion = service.delete(
                str(created["credential_id"]),
                expected_version=2,
                confirmed=True,
            )
            self.assertTrue(deletion["tombstoned"])
            self.assertEqual(service.list_credentials(), ())
            with self.assertRaises(InteractiveVaultError):
                vault.resolve(
                    str(created["credential_id"]),
                    purpose=VaultAccessPurpose.NETCONF_AUTH,
                )


@unittest.skipUnless(os.name == "nt", "CurrentUser DPAPI Vault requires Windows")
class WorkbenchCredentialGuiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.application = QApplication.instance() or QApplication([])
        cls.tokens = load_design_tokens()
        apply_theme(cls.application, cls.tokens, dark=False, high_contrast=False)

    def test_gui_creates_rotates_and_tombstones_without_revealing_secret(self) -> None:
        with tempfile.TemporaryDirectory(dir=".codex-tmp") as directory:
            runtime = WorkbenchRuntime(
                WorkbenchRuntimeConfig(
                    Path(directory).resolve(),
                    Path("docs/requirements/build-capability-manifest.json").resolve(),
                )
            )
            window = build_workbench_window(runtime, close_runtime=False)
            first_secret = "gui-vault-first-canary"
            second_secret = "gui-vault-second-canary"
            try:
                window.show()
                self._wait_for_tasks(window)
                window.syslog_live_timer.stop()
                window._select_page(18)
                self._wait_for_tasks(window)
                self.assertEqual(window.vault_table.rowCount(), 0)

                window.vault_kind.setCurrentIndex(
                    window.vault_kind.findData("NETCONF_PASSWORD")
                )
                window.vault_label.setText("GUI lab router")
                window.vault_public_value.setText("operator")
                window.vault_primary_secret.setText(first_secret)
                window._save_vault_credential()
                self.assertEqual(window.vault_primary_secret.text(), "")
                self._wait_for_tasks(window)
                self.assertEqual(window.vault_table.rowCount(), 1)
                self.assertNotIn(first_secret, str(window.vault_credentials))
                self.assertEqual(window.vault_credentials[0]["version"], 1)

                window.vault_table.selectRow(0)
                self.application.processEvents()
                window.vault_primary_secret.setText(second_secret)
                window._save_vault_credential()
                self._wait_for_tasks(window)
                self.assertEqual(window.vault_table.rowCount(), 1)
                self.assertEqual(window.vault_credentials[0]["version"], 2)
                self.assertNotIn(second_secret, str(window.vault_credentials))

                window.vault_table.selectRow(0)
                self.application.processEvents()
                window.vault_delete_confirm.setChecked(True)
                self.assertTrue(window.vault_delete_button.isEnabled())
                window._delete_vault_credential()
                self._wait_for_tasks(window)
                self.assertEqual(window.vault_table.rowCount(), 0)
                self.assertIn("평문 비밀 반환 0건", window.vault_summary.text())
            finally:
                window.syslog_live_timer.stop()
                self._wait_for_tasks(window)
                window.close()
                runtime.close()

    def _wait_for_tasks(self, window: object, *, timeout: float = 20) -> None:
        deadline = time.monotonic() + timeout
        while window._tasks and time.monotonic() < deadline:  # type: ignore[attr-defined]
            self.application.processEvents()
            time.sleep(0.01)
        self.application.processEvents()
        if window._tasks:  # type: ignore[attr-defined]
            self.fail("Workbench UI background task timed out")


if __name__ == "__main__":
    unittest.main()
