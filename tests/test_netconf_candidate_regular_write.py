from __future__ import annotations

import hashlib
import tempfile
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from netverify.netconf import (
    CandidateRegularWriteError,
    CandidateRegularWriteRequest,
    CandidateRegularWriteStatus,
    NetconfCandidateRegularWriteExecutor,
    NetconfCapabilities,
    NetconfSession,
    NetconfWriteCheckResult,
    NetconfWriteExecutorLimits,
    SqliteRecoveryWatchdog,
    WatchdogArmRecord,
    WatchdogFailureDomains,
    WatchdogLease,
    WatchdogRollbackPlan,
    WatchdogRollbackStep,
    WatchdogState,
    build_candidate_regular_write_plan,
    calculate_regular_write_context_hash,
)
from tests.test_netconf_write_executor import (
    ScriptedWriteTransport,
    _hello_payload,
)

_NOW = datetime(2026, 8, 5, 6, 0, tzinfo=timezone.utc)  # noqa: UP017
_CONFIG = b'<system xmlns="urn:netverify:fixture:system"><hostname>regular</hostname></system>'
_BEFORE = "b" * 64
_AFTER = "a" * 64
_EVIDENCE = "e" * 64
_ENGINE_CERT = "SHA256:engine-certificate"
_WATCHDOG_CERT = "SHA256:watchdog-certificate"
_ENDPOINT = "endpoint-netconf-write-001"
_CONFIRM_NONCE = "approval-bound-confirm-001"


class FakeOobAdapter:
    def __init__(self) -> None:
        self.snapshot_hash = _BEFORE
        self.rollback_calls: list[str] = []

    def verify_arm(self, record: WatchdogArmRecord) -> tuple[bool, str]:
        return record.oob_credential_ref == "credential-ref:oob-local", _EVIDENCE

    def current_snapshot_hash(self, record: WatchdogArmRecord) -> str:
        del record
        return self.snapshot_hash

    def verify_postcheck(self, record: WatchdogArmRecord, evidence_hash: str) -> bool:
        del record
        return evidence_hash == _EVIDENCE

    def apply_rollback_step(self, record: WatchdogArmRecord, step: WatchdogRollbackStep) -> str:
        del record
        self.rollback_calls.append(step.exact_netconf_rpc)
        self.snapshot_hash = step.expected_post_hash
        return self.snapshot_hash


class CandidateRegularWriteTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.adapter = FakeOobAdapter()
        self.watchdog = SqliteRecoveryWatchdog(
            Path(self.temp.name) / "watchdog.sqlite3",
            adapter=self.adapter,
            signing_key=Ed25519PrivateKey.generate(),
            data_key=b"k" * 32,
            key_reference="service-vault:watchdog-data-key",
            certificate_fingerprint=_WATCHDOG_CERT,
            clock=lambda: _NOW,
            monotonic=lambda: 100.0,
            monotonic_epoch="boot-1",
        )
        self.addCleanup(self.watchdog.close)

    def _record(self, arm_id: str = "arm-001") -> WatchdogArmRecord:
        return WatchdogArmRecord(
            arm_id=arm_id,
            run_id="run-001",
            action_id="action-001",
            nonce=f"nonce-{arm_id}",
            target_device_id=_ENDPOINT,
            vendor="fixture-vendor",
            product="fixture-product",
            release="1.0",
            oob_endpoint="198.51.100.20:830",
            oob_credential_ref="credential-ref:oob-local",
            server_pin="SHA256:oob-server-pin",
            before_snapshot_hash=_BEFORE,
            before_reachability_hash="1" * 64,
            rollback_plan=WatchdogRollbackPlan(
                "netverify-watchdog-rollback/v1",
                "2" * 64,
                (
                    WatchdogRollbackStep(
                        "restore-before",
                        (
                            '<rpc message-id="rollback-1"><edit-config>'
                            "<target><running/></target></edit-config></rpc>"
                        ),
                        _AFTER,
                        _BEFORE,
                    ),
                ),
            ),
            policy_version="O-08/v1",
            policy_hash="3" * 64,
            approval_hash="4" * 64,
            confirm_nonce_hash=hashlib.sha256(_CONFIRM_NONCE.encode()).hexdigest(),
            approver="operator-001",
            approval_expires_at=_NOW + timedelta(minutes=10),
            engine_certificate_fingerprint=_ENGINE_CERT,
            watchdog_certificate_fingerprint=_WATCHDOG_CERT,
            engine_clock_hash="5" * 64,
            watchdog_clock_hash="6" * 64,
            failure_domains=WatchdogFailureDomains(
                "engine-host",
                "watchdog-host",
                "engine-service",
                "watchdog-service",
                "engine-workspace",
                "watchdog-workspace",
                "power-a",
                "power-b",
                "inband-network",
                "oob-network",
            ),
            lease=WatchdogLease(
                _NOW + timedelta(minutes=5),
                "boot-1",
                200.0,
                120.0,
                20.0,
                5.0,
                2,
            ),
            watchdog_binary_hash="7" * 64,
            watchdog_sbom_hash="8" * 64,
        )

    def _plan(self, record: WatchdogArmRecord, capabilities: NetconfCapabilities):
        request = CandidateRegularWriteRequest(
            target_device_id=_ENDPOINT,
            target_allowed=True,
            lab_opt_in=True,
            advanced_policy_approved=True,
            schema_hash="9" * 64,
            fixture_hash=hashlib.sha256(_CONFIG).hexdigest(),
            before_snapshot_hash=_BEFORE,
            rollback_plan_hash=record.rollback_plan.plan_hash,
            rollback_fixture_hash=record.rollback_plan.fixture_hash,
            oob_reachability_hash=record.before_reachability_hash,
            inventory_hash="c" * 64,
            policy_hash=record.policy_hash,
            watchdog_arm_id=record.arm_id,
            watchdog_record_hash=record.record_hash,
            approval_binding_hash=None,
            approval_expires_at=record.approval_expires_at,
        )
        request = replace(
            request, approval_binding_hash=calculate_regular_write_context_hash(request)
        )
        return build_candidate_regular_write_plan(request, capabilities, now=_NOW)

    async def _open(self, capabilities: NetconfCapabilities, *, blocked: set[str] | None = None):
        transport = ScriptedWriteTransport(capabilities, blocked_reply_labels=blocked)
        session = NetconfSession(transport, _hello_payload("client-hello-base11.wire"))
        await session.start()
        return session, transport

    async def test_happy_path_regular_commit_confirms_watchdog(self) -> None:
        capabilities = NetconfCapabilities(True, False, False, validate=True)
        record = self._record()
        receipt = self.watchdog.arm(record, engine_certificate_fingerprint=_ENGINE_CERT)
        self.adapter.snapshot_hash = _AFTER
        plan = self._plan(record, capabilities)
        session, transport = await self._open(capabilities)
        executor = NetconfCandidateRegularWriteExecutor(session, clock=lambda: _NOW)

        result = await executor.execute(
            plan,
            _CONFIG,
            watchdog=self.watchdog,
            armed_receipt=receipt,
            engine_certificate_fingerprint=_ENGINE_CERT,
            post_check=lambda: _passing_check(),
            confirm_nonce=_CONFIRM_NONCE,
        )

        self.assertEqual(
            transport.operations,
            ["lock", "edit-config", "validate", "commit", "unlock"],
        )
        self.assertEqual(result.status, CandidateRegularWriteStatus.CONFIRMED)
        self.assertEqual(self.watchdog.state(record.arm_id), WatchdogState.DISARMED)
        self.assertEqual(
            [item.state for item in self.watchdog.audit_feed(record.arm_id)],
            [
                WatchdogState.ARMING,
                WatchdogState.ARMED,
                WatchdogState.HEARTBEATING,
                WatchdogState.DISARMED,
            ],
        )

    async def test_invalid_armed_receipt_blocks_first_write_rpc(self) -> None:
        capabilities = NetconfCapabilities(True, False, False)
        record = self._record()
        receipt = self.watchdog.arm(record, engine_certificate_fingerprint=_ENGINE_CERT)
        receipt = replace(receipt, signature_b64="AAAA")
        plan = self._plan(record, capabilities)
        session, transport = await self._open(capabilities)
        executor = NetconfCandidateRegularWriteExecutor(session, clock=lambda: _NOW)

        with self.assertRaises(CandidateRegularWriteError) as caught:
            await executor.execute(
                plan,
                _CONFIG,
                watchdog=self.watchdog,
                armed_receipt=receipt,
                engine_certificate_fingerprint=_ENGINE_CERT,
                post_check=lambda: _passing_check(),
                confirm_nonce=_CONFIRM_NONCE,
            )

        self.assertEqual(caught.exception.code, "NETCONF_REGULAR_ARMED_RECEIPT_INVALID")
        self.assertEqual(transport.operations, [])

    async def test_commit_response_loss_leaves_watchdog_armed_then_rolls_back(self) -> None:
        capabilities = NetconfCapabilities(True, False, False)
        record = self._record()
        receipt = self.watchdog.arm(record, engine_certificate_fingerprint=_ENGINE_CERT)
        self.adapter.snapshot_hash = _AFTER
        plan = self._plan(record, capabilities)
        session, transport = await self._open(capabilities, blocked={"commit"})
        executor = NetconfCandidateRegularWriteExecutor(
            session,
            limits=NetconfWriteExecutorLimits(rpc_timeout_seconds=0.2),
            clock=lambda: _NOW,
        )

        with self.assertRaises(CandidateRegularWriteError) as caught:
            await executor.execute(
                plan,
                _CONFIG,
                watchdog=self.watchdog,
                armed_receipt=receipt,
                engine_certificate_fingerprint=_ENGINE_CERT,
                post_check=lambda: _passing_check(),
                confirm_nonce=_CONFIRM_NONCE,
            )

        self.assertEqual(caught.exception.result.status, CandidateRegularWriteStatus.WATCHDOG_ARMED)
        self.assertEqual(self.watchdog.state(record.arm_id), WatchdogState.HEARTBEATING)
        rollback = self.watchdog.expire(record.arm_id, force=True)
        self.assertEqual(rollback.state, WatchdogState.ROLLED_BACK)
        self.assertEqual(
            self.adapter.rollback_calls, [record.rollback_plan.steps[0].exact_netconf_rpc]
        )
        self.assertNotIn(
            record.rollback_plan.steps[0].exact_netconf_rpc.encode(),
            (Path(self.temp.name) / "watchdog.sqlite3").read_bytes(),
        )


async def _passing_check() -> NetconfWriteCheckResult:
    return NetconfWriteCheckResult(True, _EVIDENCE)


if __name__ == "__main__":
    unittest.main()
