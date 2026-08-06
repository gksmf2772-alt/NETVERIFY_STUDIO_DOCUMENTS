from __future__ import annotations

import hashlib
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from netverify.supply import PackageSignatureEvidence
from netverify.windows import (
    MigrationReceipt,
    MsiPackagePlan,
    ObservedPackageHost,
    OwnedPackageResource,
    OwnedResourceKind,
    PackageKind,
    PackageLifecyclePlan,
    PackageOperation,
    SupportedPackageHostMatrix,
    UpgradeBackupReceipt,
    WindowsPackageError,
    WriterDrainReceipt,
    build_msi_package,
    execute_package_lifecycle,
    validate_package_host,
    verify_msi_package,
)
from tests.test_supply_sbom import _stage


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


class _LifecycleAdapter:
    def __init__(self, exit_code: int = 0) -> None:
        self.exit_code = exit_code
        self.events: list[str] = []

    def drain_writers(self, owner_id: str) -> WriterDrainReceipt:
        self.events.append("drain")
        return WriterDrainReceipt(owner_id, 0, _hash("drain"))

    def create_closed_backup(self, owner_id: str) -> UpgradeBackupReceipt:
        self.events.append("backup")
        return UpgradeBackupReceipt(owner_id, _hash("backup"), _hash("before"))

    def migrate(
        self,
        owner_id: str,
        backup: UpgradeBackupReceipt,
    ) -> MigrationReceipt:
        self.events.append("migrate")
        return MigrationReceipt("schema-v2", backup.source_state_sha256, _hash("after"))

    def restore_backup(self, owner_id: str, backup: UpgradeBackupReceipt) -> None:
        self.events.append("restore")

    def run_msiexec(self, command: tuple[str, ...]) -> int:
        self.events.append("msiexec")
        return self.exit_code

    def remove_owned_resources(
        self,
        owner_id: str,
        resources: tuple[OwnedPackageResource, ...],
    ) -> tuple[str, ...]:
        self.events.append("cleanup")
        return tuple(item.resource_id for item in resources)


class WindowsPackageTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temporary = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temporary.name)
        cls.bundle = cls.root / "bundle"
        cls.bundle.mkdir()
        _stage(cls.bundle)
        cls.main = build_msi_package(
            MsiPackagePlan(
                cls.bundle,
                cls.root / "NetVerifyStudio.msi",
                "1.0.0",
                "package-fixture",
            )
        )
        cls.signature = PackageSignatureEvidence(
            package_sha256=cls.main.package_sha256,
            signature_receipt_sha256=_hash("authenticode-receipt"),
            publisher="NetVerify Studio Test Publisher",
            certificate_thumbprint_sha256=_hash("certificate"),
            verification_provider="WinVerifyTrust fixture",
            verified_at_ns=100,
        )
        cls.matrix = SupportedPackageHostMatrix(
            editions=("Enterprise",),
            builds=(26100,),
            locales=("ko-KR",),
            gpo_profile_hashes=(_hash("approved-gpo"),),
        )
        cls.host = ObservedPackageHost(
            "Enterprise",
            26100,
            "x86_64",
            "ko-KR",
            _hash("approved-gpo"),
            True,
            True,
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    def _plan(
        self,
        operation: PackageOperation,
        resources: tuple[OwnedPackageResource, ...] = (),
    ) -> PackageLifecyclePlan:
        return PackageLifecyclePlan(
            operation=operation,
            package=self.main,
            host=self.host,
            supported_hosts=self.matrix,
            signature=self.signature,
            log_path=self.root / "logs" / f"{operation.value}.log",
            project_root=self.root / "project",
            vault_root=self.root / "vault",
            owned_resources=resources,
        )

    def test_builds_offline_main_and_optional_service_msi(self) -> None:
        verified = verify_msi_package(Path(self.main.package_path))
        self.assertEqual(verified.product_code, self.main.product_code)
        self.assertEqual(
            verified.bundle_manifest_sha256,
            self.main.bundle_manifest_sha256,
        )
        self.assertEqual(verified.file_count, 31)
        self.assertTrue(verified.embedded_cabinet)

        service = build_msi_package(
            MsiPackagePlan(
                self.bundle,
                self.root / "NetVerifyStudioService.msi",
                "1.0.0",
                "package-fixture",
                kind=PackageKind.SERVICE,
            )
        )
        self.assertEqual(service.kind, PackageKind.SERVICE)
        self.assertNotEqual(service.product_code, self.main.product_code)
        self.assertNotEqual(service.upgrade_code, self.main.upgrade_code)
        self.assertEqual(service.file_count, self.main.file_count)

    def test_upgrade_orders_safety_steps_and_restores_on_failure(self) -> None:
        with patch(
            "netverify.windows.package.inspect_authenticode_package",
            return_value=self.signature,
        ):
            adapter = _LifecycleAdapter()
            receipt = execute_package_lifecycle(
                self._plan(PackageOperation.UPGRADE),
                adapter,
            )
            self.assertEqual(adapter.events, ["drain", "backup", "migrate", "msiexec"])
            self.assertEqual(receipt.migration_id, "schema-v2")
            self.assertEqual(receipt.command[1], "/i")

            failed = _LifecycleAdapter(exit_code=1603)
            with self.assertRaises(WindowsPackageError) as context:
                execute_package_lifecycle(
                    self._plan(PackageOperation.UPGRADE),
                    failed,
                )
            self.assertEqual(context.exception.code, "PACKAGE_MSIEXEC_FAILED")
            self.assertEqual(
                failed.events,
                ["drain", "backup", "migrate", "msiexec", "restore"],
            )

    def test_host_and_owner_scoped_uninstall_fail_closed(self) -> None:
        resources = (
            OwnedPackageResource(
                OwnedResourceKind.FIREWALL_RULE,
                "NetVerify Studio Syslog UDP",
                "netverify-studio-main",
            ),
            OwnedPackageResource(
                OwnedResourceKind.SERVICE,
                "NetVerifyStudioService",
                "netverify-studio-main",
            ),
            OwnedPackageResource(
                OwnedResourceKind.TEMP,
                "installer-cache",
                "netverify-studio-main",
                self.root / "installer-cache",
            ),
        )
        with patch(
            "netverify.windows.package.inspect_authenticode_package",
            return_value=self.signature,
        ):
            adapter = _LifecycleAdapter()
            receipt = execute_package_lifecycle(
                self._plan(PackageOperation.UNINSTALL, resources),
                adapter,
            )
            self.assertEqual(adapter.events, ["msiexec", "cleanup"])
            self.assertEqual(receipt.command[1], "/x")
            self.assertEqual(
                receipt.removed_resource_ids,
                tuple(sorted(item.resource_id for item in resources)),
            )

            forbidden = replace(
                resources[-1],
                path=self.root / "project" / "cache",
            )
            with self.assertRaises(WindowsPackageError) as protected:
                execute_package_lifecycle(
                    self._plan(PackageOperation.UNINSTALL, (forbidden,)),
                    _LifecycleAdapter(),
                )
            self.assertEqual(protected.exception.code, "PACKAGE_USER_DATA_DELETE_FORBIDDEN")

            wrong_owner = replace(
                resources[0],
                owner_id="another-product",
            )
            with self.assertRaises(WindowsPackageError) as ownership:
                execute_package_lifecycle(
                    self._plan(PackageOperation.UNINSTALL, (wrong_owner,)),
                    _LifecycleAdapter(),
                )
            self.assertEqual(
                ownership.exception.code,
                "PACKAGE_RESOURCE_OWNER_MISMATCH",
            )

        unsupported = replace(self.host, architecture="arm64")
        with self.assertRaises(WindowsPackageError) as host_error:
            validate_package_host(unsupported, self.matrix)
        self.assertEqual(
            host_error.exception.code,
            "PACKAGE_HOST_ARCHITECTURE_UNSUPPORTED",
        )


if __name__ == "__main__":
    unittest.main()
