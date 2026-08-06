from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from netverify.api import sign_service_client_acl
from netverify.supply import PackageSignatureEvidence
from netverify.windows import (
    ElevatedMutationPlan,
    HelperExecutionReceipt,
    HostOperation,
    HostOperationRequest,
    MutationPersistence,
    MutationState,
    PowerShellServiceDaclInspector,
    RecoveryTrigger,
    ServiceAccountKind,
    ServiceApiBinding,
    ServiceEnginePlan,
    ServiceEngineStartReceipt,
    ServiceEngineStopReceipt,
    ServiceHostMutationJournal,
    ServiceIdentityPlan,
    ServiceRuntimeController,
    ServiceRuntimePolicy,
    ServiceRuntimeState,
    ServiceRuntimeStore,
    ServiceSidDaclEvidence,
    ServiceStartMode,
    ServiceVaultPlan,
    ServiceVaultScope,
    ServiceWriterLeaseReceipt,
    WindowsServiceError,
    WriterDrainReceipt,
    execute_elevated_host_mutation,
    recover_elevated_host_mutations,
    service_client_acl_set_sha256,
    sign_elevated_helper_approval,
    validate_service_api_binding,
    validate_service_vault,
)


def _hash(value: str | bytes) -> str:
    payload = value if isinstance(value, bytes) else value.encode()
    return hashlib.sha256(payload).hexdigest()


def _request(
    operation: HostOperation,
    resource_id: str,
    parameters: dict[str, str],
) -> HostOperationRequest:
    return HostOperationRequest(
        operation,
        "netverify-studio-service",
        resource_id,
        tuple(sorted(parameters.items())),
    )


class _HelperAdapter:
    def __init__(self, journal: ServiceHostMutationJournal) -> None:
        self.journal = journal
        self.resources: set[str] = set()
        self.fail_after_mutation = False
        self.events: list[str] = []

    def execute_once(
        self,
        transaction_id: str,
        request: HostOperationRequest,
    ) -> HelperExecutionReceipt:
        self.events.append(f"execute:{request.operation.value}")
        if self.journal.state(transaction_id) != "PREPARED":
            raise AssertionError("journal was not durable before host mutation")
        self.resources.add(request.resource_id)
        if self.fail_after_mutation:
            raise RuntimeError("simulated helper response loss")
        return HelperExecutionReceipt(
            transaction_id,
            request.sha256,
            request.owner_id,
            1,
            0,
        )

    def probe(self, request: HostOperationRequest) -> MutationState:
        self.events.append(f"probe:{request.resource_id}")
        return (
            MutationState.PRESENT if request.resource_id in self.resources else MutationState.ABSENT
        )

    def compensate_once(
        self,
        transaction_id: str,
        request: HostOperationRequest,
    ) -> HelperExecutionReceipt:
        self.events.append(f"compensate:{request.operation.value}")
        self.resources.discard(request.resource_id)
        return HelperExecutionReceipt(
            transaction_id,
            request.sha256,
            request.owner_id,
            1,
            0,
        )


class _EngineAdapter:
    def __init__(self) -> None:
        self.events: list[str] = []
        self.pid = 1000
        self.fail_drain_once = False

    def acquire_writer_lease(self, plan: ServiceEnginePlan) -> ServiceWriterLeaseReceipt:
        self.events.append("lease")
        return ServiceWriterLeaseReceipt(
            plan.owner_id,
            f"lease-{self.pid}",
            plan.identity.service_sid,
            plan.api_binding.endpoint,
        )

    def start_engine(
        self,
        plan: ServiceEnginePlan,
        lease: ServiceWriterLeaseReceipt,
    ) -> ServiceEngineStartReceipt:
        self.events.append("start")
        self.pid += 1
        return ServiceEngineStartReceipt(
            plan.owner_id,
            f"engine-{self.pid}",
            self.pid,
            plan.identity.service_sid,
            plan.api_binding.endpoint,
            plan.api_binding.tls_server_certificate_sha256,
        )

    def drain_writers(self, owner_id: str, deadline_ms: int) -> WriterDrainReceipt:
        self.events.append(f"drain:{deadline_ms}")
        if self.fail_drain_once:
            self.fail_drain_once = False
            raise RuntimeError("simulated drain interruption")
        return WriterDrainReceipt(owner_id, 0, _hash("writer-drain"))

    def stop_engine(self, owner_id: str, deadline_ms: int) -> ServiceEngineStopReceipt:
        self.events.append(f"stop:{deadline_ms}")
        return ServiceEngineStopReceipt(owner_id, True, True, 0)

    def terminate_engine(self, owner_id: str) -> ServiceEngineStopReceipt:
        self.events.append("terminate")
        return ServiceEngineStopReceipt(owner_id, True, False, 0)

    def release_writer_lease(
        self,
        owner_id: str,
        lease: ServiceWriterLeaseReceipt,
    ) -> None:
        self.events.append(f"release:{lease.lease_id}")


class WindowsServiceTest(unittest.TestCase):
    def test_signed_one_shot_helper_journals_and_recovers_exact_owner(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            helper = root / "nvs-elevated-helper.exe"
            helper.write_bytes(b"signed-helper-fixture")
            signature = PackageSignatureEvidence(
                _hash(helper.read_bytes()),
                _hash("authenticode-receipt"),
                "NetVerify Studio Test Publisher",
                _hash("publisher-certificate"),
                "WinVerifyTrust fixture",
                100,
            )
            journal = ServiceHostMutationJournal(root / "host-journal.sqlite3")
            adapter = _HelperAdapter(journal)
            key = Ed25519PrivateKey.generate()
            install = _request(
                HostOperation.INSTALL_SERVICE,
                "NetVerifyStudioEngine",
                {
                    "account_name": r"DOMAIN\nvs$",
                    "binary_path": r"C:\Program Files\NetVerify Studio\nvs-engine.exe",
                    "service_name": "NetVerifyStudioEngine",
                    "start_mode": "delayed-auto",
                },
            )
            remove = _request(
                HostOperation.REMOVE_SERVICE,
                install.resource_id,
                {"service_name": "NetVerifyStudioEngine"},
            )
            approval = sign_elevated_helper_approval(
                owner_id=install.owner_id,
                helper_sha256=signature.package_sha256,
                operation=install,
                compensation=remove,
                issued_at_ns=90,
                expires_at_ns=300,
                private_key=key,
            )
            plan = ElevatedMutationPlan(
                "install-service",
                helper,
                signature,
                install,
                remove,
                MutationPersistence.INSTALL_OWNED,
                approval,
            )
            with patch(
                "netverify.windows.service.inspect_authenticode_package",
                return_value=signature,
            ):
                receipt = execute_elevated_host_mutation(
                    plan,
                    journal,
                    adapter,
                    key.public_key(),
                    now_ns=100,
                )
            self.assertEqual(receipt.state, "APPLIED")
            self.assertEqual(journal.state(plan.transaction_id), "APPLIED")

            firewall = _request(
                HostOperation.ADD_FIREWALL_RULE,
                "NetVerify Studio API",
                {
                    "direction": "inbound",
                    "local_address": "127.0.0.1",
                    "local_port": "18443",
                    "protocol": "tcp",
                    "remote_cidr": "127.0.0.0/8",
                    "rule_name": "NetVerify Studio API",
                },
            )
            remove_firewall = _request(
                HostOperation.REMOVE_FIREWALL_RULE,
                firewall.resource_id,
                {"rule_name": "NetVerify Studio API"},
            )
            failed_plan = ElevatedMutationPlan(
                "leased-firewall",
                helper,
                signature,
                firewall,
                remove_firewall,
                MutationPersistence.LEASED,
                sign_elevated_helper_approval(
                    owner_id=firewall.owner_id,
                    helper_sha256=signature.package_sha256,
                    operation=firewall,
                    compensation=remove_firewall,
                    issued_at_ns=90,
                    expires_at_ns=300,
                    private_key=key,
                ),
            )
            adapter.fail_after_mutation = True
            with patch(
                "netverify.windows.service.inspect_authenticode_package",
                return_value=signature,
            ):
                with self.assertRaises(RuntimeError):
                    execute_elevated_host_mutation(
                        failed_plan,
                        journal,
                        adapter,
                        key.public_key(),
                        now_ns=100,
                    )
                recovered = recover_elevated_host_mutations(
                    journal,
                    owner_id=firewall.owner_id,
                    trigger=RecoveryTrigger.REBOOT,
                    helper_path=helper,
                    helper_signature=signature,
                    adapter=adapter,
                    now_ns=200,
                )
            self.assertEqual(recovered[0].state, "COMPENSATED")
            self.assertNotIn(firewall.resource_id, adapter.resources)
            self.assertIn(install.resource_id, adapter.resources)

    def test_service_identity_vault_dacl_and_authenticated_api_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            sid = "S-1-5-80-1234-5678"
            identity = ServiceIdentityPlan(
                ServiceAccountKind.MANAGED,
                r"DOMAIN\nvs$",
                sid,
                True,
                True,
            )
            current_user = validate_service_vault(
                identity,
                ServiceVaultPlan(
                    ServiceVaultScope.CURRENT_USER,
                    root / "vault",
                    root / "key.json",
                ),
            )
            self.assertTrue(current_user.dpapi_isolation_claimed)

            local_machine_plan = ServiceVaultPlan(
                ServiceVaultScope.LOCAL_MACHINE,
                root / "machine-vault",
                root / "machine-key.json",
            )
            with self.assertRaises(WindowsServiceError) as missing_dacl:
                validate_service_vault(identity, local_machine_plan)
            self.assertEqual(missing_dacl.exception.code, "SERVICE_VAULT_DACL_REQUIRED")
            paths = tuple(
                sorted(
                    (
                        (
                            str(local_machine_plan.vault_path.resolve()),
                            _hash("vault-sddl"),
                        ),
                        (
                            str(local_machine_plan.key_metadata_path.resolve()),
                            _hash("key-sddl"),
                        ),
                    )
                )
            )
            dacl = ServiceSidDaclEvidence(sid, True, False, (sid,), paths)
            local_machine = validate_service_vault(identity, local_machine_plan, dacl)
            self.assertFalse(local_machine.dpapi_isolation_claimed)
            local_machine_plan.vault_path.write_bytes(b"vault")
            local_machine_plan.key_metadata_path.write_bytes(b"key")
            inspected_payload = [
                {
                    "application_sids": [sid],
                    "broad": False,
                    "path": str(path.resolve()),
                    "protected": True,
                    "sddl": f"D:P(A;;FA;;;{sid})",
                }
                for path in (
                    local_machine_plan.vault_path,
                    local_machine_plan.key_metadata_path,
                )
            ]
            with patch(
                "netverify.windows.service.subprocess.run",
                return_value=SimpleNamespace(
                    returncode=0,
                    stdout=json.dumps(inspected_payload).encode(),
                ),
            ):
                inspected = PowerShellServiceDaclInspector().inspect(
                    sid,
                    (
                        local_machine_plan.vault_path,
                        local_machine_plan.key_metadata_path,
                    ),
                )
            self.assertEqual(inspected.allowed_application_sids, (sid,))

            key = Ed25519PrivateKey.generate()
            acl = sign_service_client_acl(
                actor="service-ui",
                certificate_der=b"client-certificate-fixture",
                client_cidrs=("127.0.0.0/8",),
                methods=("GET", "POST"),
                path_prefixes=("/v1",),
                issued_at_ns=90,
                expires_at_ns=300,
                private_key=key,
            )
            binding = ServiceApiBinding(
                "127.0.0.1",
                18443,
                _hash("server-certificate"),
                service_client_acl_set_sha256((acl,)),
            )
            readiness, authority = validate_service_api_binding(
                binding,
                (acl,),
                key.public_key(),
                now_ns=100,
            )
            self.assertEqual(readiness.endpoint, "https://127.0.0.1:18443")
            self.assertIsNotNone(authority)

            with self.assertRaises(WindowsServiceError) as remote_identity:
                ServiceIdentityPlan(
                    ServiceAccountKind.LOCAL_SERVICE,
                    r"NT AUTHORITY\LocalService",
                    sid,
                    True,
                    True,
                )
            self.assertEqual(
                remote_identity.exception.code,
                "SERVICE_REMOTE_IDENTITY_UNAVAILABLE",
            )
            with self.assertRaises(WindowsServiceError) as tampered_acl:
                validate_service_api_binding(
                    binding,
                    (replace(acl, actor="attacker"),),
                    key.public_key(),
                    now_ns=100,
                )
            self.assertEqual(tampered_acl.exception.code, "SERVICE_API_ACL_HASH_MISMATCH")

    def test_runtime_bounds_crash_restart_and_resumable_upgrade_drain(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            engine = root / "nvs-engine.exe"
            engine.write_bytes(b"engine-binary-fixture")
            sid = "S-1-5-80-1234-5678"
            identity = ServiceIdentityPlan(
                ServiceAccountKind.MANAGED,
                r"DOMAIN\nvs$",
                sid,
                True,
            )
            vault = validate_service_vault(
                identity,
                ServiceVaultPlan(
                    ServiceVaultScope.CURRENT_USER,
                    root / "vault",
                    root / "key.json",
                ),
            )
            key = Ed25519PrivateKey.generate()
            acl = sign_service_client_acl(
                actor="service-ui",
                certificate_der=b"client-certificate-fixture",
                client_cidrs=("127.0.0.0/8",),
                methods=("GET",),
                path_prefixes=("/v1",),
                issued_at_ns=90,
                expires_at_ns=10_000_000_000,
                private_key=key,
            )
            binding = ServiceApiBinding(
                "127.0.0.1",
                18443,
                _hash("server-certificate"),
                service_client_acl_set_sha256((acl,)),
            )
            api, _ = validate_service_api_binding(
                binding,
                (acl,),
                key.public_key(),
                now_ns=100,
            )
            policy = ServiceRuntimePolicy(
                ServiceStartMode.DELAYED_AUTO,
                _hash("delayed-auto-owner-approval"),
                5_000,
                9_000,
                1_000_000_000,
                1,
            )
            plan = ServiceEnginePlan(
                "netverify-studio-service",
                engine,
                _hash(engine.read_bytes()),
                identity,
                vault,
                binding,
                api,
                policy,
            )
            ticks = iter((100, 200, 300, 400, 500, 600, 700, 800, 900, 1000))
            adapter = _EngineAdapter()
            store = ServiceRuntimeStore(root / "runtime.sqlite3")
            controller = ServiceRuntimeController(
                plan,
                store,
                adapter,
                clock_ns=lambda: next(ticks),
            )
            self.assertEqual(controller.start().state, ServiceRuntimeState.RUNNING)
            with self.assertRaises(WindowsServiceError) as duplicate:
                controller.start()
            self.assertEqual(duplicate.exception.code, "SERVICE_ALREADY_ACTIVE")
            self.assertEqual(controller.record_crash().state, ServiceRuntimeState.RUNNING)
            self.assertEqual(controller.record_crash().state, ServiceRuntimeState.FAILED)

            upgrade_plan = replace(plan, owner_id="netverify-upgrade-fixture")
            upgrade_store = ServiceRuntimeStore(root / "upgrade-runtime.sqlite3")
            upgrade_adapter = _EngineAdapter()
            upgrade_controller = ServiceRuntimeController(
                upgrade_plan,
                upgrade_store,
                upgrade_adapter,
                clock_ns=lambda: next(ticks),
            )
            upgrade_controller.start()
            upgrade_adapter.fail_drain_once = True
            with self.assertRaises(RuntimeError):
                upgrade_controller.drain_for_upgrade()
            self.assertEqual(
                upgrade_store.load(upgrade_plan.owner_id).state,
                ServiceRuntimeState.DRAINING,
            )
            resumed = ServiceRuntimeController(
                upgrade_plan,
                upgrade_store,
                upgrade_adapter,
                clock_ns=lambda: next(ticks),
            ).drain_for_upgrade()
            self.assertEqual(resumed.state, ServiceRuntimeState.STOPPED)
            self.assertIn("drain:9000", upgrade_adapter.events)
            self.assertIn("stop:9000", upgrade_adapter.events)


if __name__ == "__main__":
    unittest.main()
