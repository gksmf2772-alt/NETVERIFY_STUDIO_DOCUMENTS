from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from netverify.platform_runtime import (
    BundleAsset,
    BundledDependency,
    BundleEntryPoint,
    RuntimeRole,
    create_manifest,
    write_manifest,
)
from netverify.supply import (
    CveException,
    PackageSignatureEvidence,
    SupplyChainError,
    SupplyFileKind,
    VendorAssetKind,
    VendorRedistributionApproval,
    VulnerabilityFinding,
    create_enterprise_sbom,
    enterprise_sbom_bytes,
    sign_supply_chain_approval,
    verify_enterprise_supply_chain,
)

_DEPENDENCIES = (
    "asyncssh",
    "cpython",
    "cryptography",
    "duckdb",
    "pyarrow",
    "pyside6",
    "pyyaml",
)


def _write(root: Path, relative: str, content: bytes) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)


def _stage(root: Path) -> None:
    entries = (
        BundleEntryPoint(RuntimeRole.CLI, "bin/nvs.exe"),
        BundleEntryPoint(RuntimeRole.ENGINE, "bin/nvs-engine.exe"),
        BundleEntryPoint(RuntimeRole.STORAGE, "bin/nvs-storage.exe"),
        BundleEntryPoint(RuntimeRole.UI, "bin/NetVerifyStudio.exe"),
        BundleEntryPoint(RuntimeRole.WORKER, "bin/nvs-worker.exe"),
    )
    assets = (
        BundleAsset("dependency_licenses", "licenses/THIRD_PARTY_LICENSES.json"),
        BundleAsset("fixture", "fixtures/smoke.json"),
        BundleAsset("fixture", "vendor/dictionaries/vendor.dict"),
        BundleAsset("fixture", "vendor/drivers/capture.sys"),
        BundleAsset("fixture", "vendor/mibs/vendor.mib"),
        BundleAsset("fixture", "vendor/yang/vendor.yang"),
        BundleAsset("manifest_verifier", "bin/nvs-bundle.exe"),
        BundleAsset("profile", "profiles/default.json"),
        BundleAsset("readme", "README_FIRST.md"),
        BundleAsset("schema", "schemas/scenario.schema.json"),
    )
    dependencies = tuple(
        BundledDependency(
            name,
            "1.0.0",
            "LicenseRef-Test",
            (
                f"licenses/{name}/LICENSE.txt",
                f"runtime/{name}.bin",
            ),
            (f"licenses/{name}/LICENSE.txt",),
        )
        for name in _DEPENDENCIES
    )
    for entry in entries:
        _write(root, entry.path, f"entry:{entry.role.value}".encode())
    for asset in assets:
        _write(root, asset.path, f"asset:{asset.kind}:{asset.path}".encode())
    for dependency in dependencies:
        for path in dependency.files:
            _write(root, path, f"dependency:{dependency.name}:{path}".encode())
    manifest = create_manifest(
        root,
        version="1.0.0",
        build_id="supply-fixture",
        entry_points=entries,
        assets=assets,
        dependencies=dependencies,
    )
    write_manifest(root, manifest)


def _package_evidence(package: Path) -> PackageSignatureEvidence:
    return PackageSignatureEvidence(
        package_sha256=hashlib.sha256(package.read_bytes()).hexdigest(),
        signature_receipt_sha256=hashlib.sha256(b"valid-authenticode-receipt").hexdigest(),
        publisher="NetVerify Studio Test Publisher",
        certificate_thumbprint_sha256=hashlib.sha256(b"test-certificate").hexdigest(),
        verification_provider="WinVerifyTrust fixture",
        verified_at_ns=100,
    )


def _vendor_approvals(sbom, *, expires_at_ns: int = 300):
    kinds = {
        SupplyFileKind.VENDOR_MIB: VendorAssetKind.MIB,
        SupplyFileKind.VENDOR_YANG: VendorAssetKind.YANG,
        SupplyFileKind.DICTIONARY: VendorAssetKind.DICTIONARY,
        SupplyFileKind.DRIVER: VendorAssetKind.PACKET_DRIVER,
    }
    return tuple(
        VendorRedistributionApproval(
            item.path,
            kinds[item.kind],
            item.sha256,
            f"approval:{item.path}",
            "supply-owner",
            90,
            expires_at_ns,
            True,
        )
        for item in sbom.files
        if item.kind in kinds
    )


class EnterpriseSbomTest(unittest.TestCase):
    def _fixture(self, root: Path):
        bundle = root / "bundle"
        bundle.mkdir()
        _stage(bundle)
        package = root / "NetVerifyStudio.msi"
        package.write_bytes(b"signed-msi-fixture")
        finding = VulnerabilityFinding(
            "cpython",
            "CVE-2026-12345",
            "affected",
            "offline-advisory-snapshot",
            100,
        )
        sbom = create_enterprise_sbom(
            bundle,
            package,
            _package_evidence(package),
            created_utc="2026-08-05T00:00:00Z",
            vulnerabilities=(finding,),
        )
        exception = CveException(
            "cpython",
            finding.cve_id,
            "security-owner",
            "Network access is disabled and the affected parser is not exposed.",
            90,
            300,
        )
        return bundle, package, sbom, exception

    def test_actual_bundle_sbom_notice_vendor_and_cve_gate(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            bundle, package, sbom, exception = self._fixture(Path(temporary))
            private_key = Ed25519PrivateKey.generate()
            approval = sign_supply_chain_approval(
                sbom,
                policy_id="enterprise-supply-v1",
                owner="release-owner",
                issued_at_ns=100,
                expires_at_ns=300,
                vendor_approvals=_vendor_approvals(sbom),
                cve_exceptions=(exception,),
                private_key=private_key,
            )
            payload = enterprise_sbom_bytes(sbom)
            receipt = verify_enterprise_supply_chain(
                bundle,
                package,
                payload,
                approval,
                private_key.public_key(),
                now_ns=200,
            )

            self.assertEqual(receipt.sbom_sha256, hashlib.sha256(payload).hexdigest())
            self.assertEqual(receipt.vendor_asset_count, 4)
            self.assertEqual(receipt.cve_exception_count, 1)
            self.assertEqual(
                {item.kind for item in sbom.files if item.path.startswith("vendor/")},
                {
                    SupplyFileKind.DICTIONARY,
                    SupplyFileKind.DRIVER,
                    SupplyFileKind.VENDOR_MIB,
                    SupplyFileKind.VENDOR_YANG,
                },
            )
            self.assertEqual(json.loads(payload)["notice_sha256"], sbom.notice_sha256)

    def test_mutation_missing_vendor_approval_and_expired_cve_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            bundle, package, sbom, exception = self._fixture(Path(temporary))
            private_key = Ed25519PrivateKey.generate()
            payload = enterprise_sbom_bytes(sbom)

            approval = sign_supply_chain_approval(
                sbom,
                policy_id="enterprise-supply-v1",
                owner="release-owner",
                issued_at_ns=100,
                expires_at_ns=300,
                vendor_approvals=_vendor_approvals(sbom)[:-1],
                cve_exceptions=(exception,),
                private_key=private_key,
            )
            with self.assertRaises(SupplyChainError) as missing_vendor:
                verify_enterprise_supply_chain(
                    bundle,
                    package,
                    payload,
                    approval,
                    private_key.public_key(),
                    now_ns=200,
                )
            self.assertEqual(
                missing_vendor.exception.code,
                "SUPPLY_VENDOR_APPROVAL_MISMATCH",
            )

            expired = CveException(
                exception.component,
                exception.cve_id,
                exception.owner,
                exception.mitigation,
                90,
                150,
            )
            approval = sign_supply_chain_approval(
                sbom,
                policy_id="enterprise-supply-v1",
                owner="release-owner",
                issued_at_ns=100,
                expires_at_ns=300,
                vendor_approvals=_vendor_approvals(sbom),
                cve_exceptions=(expired,),
                private_key=private_key,
            )
            with self.assertRaises(SupplyChainError) as expired_cve:
                verify_enterprise_supply_chain(
                    bundle,
                    package,
                    payload,
                    approval,
                    private_key.public_key(),
                    now_ns=200,
                )
            self.assertEqual(expired_cve.exception.code, "SUPPLY_CVE_EXCEPTION_MISMATCH")

            package.write_bytes(b"tampered-package")
            with self.assertRaises(SupplyChainError) as package_mismatch:
                verify_enterprise_supply_chain(
                    bundle,
                    package,
                    payload,
                    approval,
                    private_key.public_key(),
                    now_ns=120,
                )
            self.assertEqual(package_mismatch.exception.code, "SUPPLY_PACKAGE_HASH_MISMATCH")


if __name__ == "__main__":
    unittest.main()
