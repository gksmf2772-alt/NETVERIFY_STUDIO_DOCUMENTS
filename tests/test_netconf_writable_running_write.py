from __future__ import annotations

import hashlib
import tempfile
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from netverify.netconf import (
    NETCONF_BASE_1_0,
    NETCONF_BASE_1_1,
    NETCONF_WRITABLE_RUNNING_CAPABILITY,
    NETCONF_XML_NAMESPACE,
    NetconfCapabilities,
    NetconfFramingCodec,
    NetconfSession,
    NetconfWritableRunningWriteExecutor,
    NetconfWriteCheckResult,
    NetconfWriteExecutorLimits,
    SqliteRecoveryWatchdog,
    WatchdogArmRecord,
    WatchdogFailureDomains,
    WatchdogLease,
    WatchdogRollbackPlan,
    WatchdogRollbackStep,
    WatchdogState,
    WritableRunningWriteError,
    WritableRunningWriteRejected,
    WritableRunningWriteRequest,
    WritableRunningWriteStatus,
    build_writable_running_write_plan,
    calculate_writable_running_context_hash,
)
from tests.test_netconf_write_executor import ScriptedWriteTransport, _hello_payload

_NOW = datetime(2026, 8, 5, 7, 0, tzinfo=timezone.utc)  # noqa: UP017
_ENDPOINT = "endpoint-netconf-write-001"
_CONFIG = b'<system xmlns="urn:netverify:fixture:system"><hostname>running</hostname></system>'
_BEFORE = "b" * 64
_AFTER = "a" * 64
_EVIDENCE = "e" * 64
_ENGINE_CERT = "SHA256:engine-running"
_WATCHDOG_CERT = "SHA256:watchdog-running"
_CONFIRM_NONCE = "running-confirm-001"


class RunningOobAdapter:
    def __init__(self) -> None:
        self.snapshot_hash = _BEFORE
        self.rollback_calls = 0

    def verify_arm(self, record: WatchdogArmRecord) -> tuple[bool, str]:
        return record.oob_credential_ref == "credential-ref:running-oob", _EVIDENCE

    def current_snapshot_hash(self, record: WatchdogArmRecord) -> str:
        del record
        return self.snapshot_hash

    def verify_postcheck(self, record: WatchdogArmRecord, evidence_hash: str) -> bool:
        del record
        return evidence_hash == _EVIDENCE and self.snapshot_hash == _AFTER

    def apply_rollback_step(self, record: WatchdogArmRecord, step: WatchdogRollbackStep) -> str:
        del record
        self.rollback_calls += 1
        self.snapshot_hash = step.expected_post_hash
        return self.snapshot_hash


class WritableRunningWriteTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.adapter = RunningOobAdapter()
        self.watchdog = SqliteRecoveryWatchdog(
            Path(self.temp.name) / "running-watchdog.sqlite3",
            adapter=self.adapter,
            signing_key=Ed25519PrivateKey.generate(),
            data_key=b"r" * 32,
            key_reference="service-vault:running-watchdog-key",
            certificate_fingerprint=_WATCHDOG_CERT,
            clock=lambda: _NOW,
            monotonic=lambda: 100.0,
            monotonic_epoch="running-boot-1",
        )
        self.addCleanup(self.watchdog.close)

    def _record(self) -> WatchdogArmRecord:
        return WatchdogArmRecord(
            arm_id="arm-running-001",
            run_id="run-running-001",
            action_id="action-running-001",
            nonce="nonce-running-001",
            target_device_id=_ENDPOINT,
            vendor="fixture-vendor",
            product="fixture-product",
            release="1.0",
            oob_endpoint="198.51.100.30:830",
            oob_credential_ref="credential-ref:running-oob",
            server_pin="SHA256:running-server-pin",
            before_snapshot_hash=_BEFORE,
            before_reachability_hash="1" * 64,
            rollback_plan=WatchdogRollbackPlan(
                "netverify-watchdog-rollback/v1",
                "2" * 64,
                (
                    WatchdogRollbackStep(
                        "restore-running",
                        (
                            '<rpc message-id="rollback-running"><edit-config>'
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
                "running-boot-1",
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
        request = WritableRunningWriteRequest(
            target_device_id=_ENDPOINT,
            target_allowed=True,
            lab_opt_in=True,
            operating_policy_approved=True,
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
            request,
            approval_binding_hash=calculate_writable_running_context_hash(request),
        )
        return build_writable_running_write_plan(request, capabilities, now=_NOW)

    async def _open(
        self,
        capabilities: NetconfCapabilities,
        *,
        blocked: set[str] | None = None,
    ):
        transport = ScriptedWriteTransport(capabilities, blocked_reply_labels=blocked)
        transport._reads.get_nowait()
        transport._server = NetconfFramingCodec()
        values = [NETCONF_BASE_1_0, NETCONF_BASE_1_1, NETCONF_WRITABLE_RUNNING_CAPABILITY]
        capability_xml = "".join(f"<capability>{value}</capability>" for value in values)
        payload = (
            f'<hello xmlns="{NETCONF_XML_NAMESPACE}"><capabilities>{capability_xml}'
            "</capabilities><session-id>801</session-id></hello>"
        ).encode()
        transport._reads.put_nowait(transport._server.encode_hello(payload))
        session = NetconfSession(transport, _hello_payload("client-hello-base11.wire"))
        await session.start()
        return session, transport

    async def test_running_happy_path_never_sends_commit_or_discard(self) -> None:
        capabilities = NetconfCapabilities(False, False, False, writable_running=True)
        record = self._record()
        receipt = self.watchdog.arm(record, engine_certificate_fingerprint=_ENGINE_CERT)
        self.adapter.snapshot_hash = _AFTER
        plan = self._plan(record, capabilities)
        session, transport = await self._open(capabilities)

        result = await NetconfWritableRunningWriteExecutor(session, clock=lambda: _NOW).execute(
            plan,
            _CONFIG,
            watchdog=self.watchdog,
            armed_receipt=receipt,
            engine_certificate_fingerprint=_ENGINE_CERT,
            post_check=_passing_check,
            confirm_nonce=_CONFIRM_NONCE,
        )

        self.assertEqual(transport.operations, ["lock", "edit-config", "unlock"])
        self.assertNotIn("commit", transport.operations)
        self.assertNotIn("discard-changes", transport.operations)
        self.assertEqual(result.status, WritableRunningWriteStatus.CONFIRMED)
        self.assertEqual(self.watchdog.state(record.arm_id), WatchdogState.DISARMED)

    def test_candidate_presence_rejects_running_plan(self) -> None:
        with self.assertRaises(WritableRunningWriteRejected) as caught:
            self._plan(
                self._record(),
                NetconfCapabilities(True, False, False, writable_running=True),
            )
        self.assertIn(
            "NETCONF_RUNNING_CANDIDATE_PRESENT",
            {issue.code for issue in caught.exception.issues},
        )

    async def test_missing_armed_receipt_blocks_first_running_rpc(self) -> None:
        capabilities = NetconfCapabilities(False, False, False, writable_running=True)
        record = self._record()
        receipt = self.watchdog.arm(record, engine_certificate_fingerprint=_ENGINE_CERT)
        plan = self._plan(record, capabilities)
        session, transport = await self._open(capabilities)

        with self.assertRaises(WritableRunningWriteError) as caught:
            await NetconfWritableRunningWriteExecutor(session, clock=lambda: _NOW).execute(
                plan,
                _CONFIG,
                watchdog=self.watchdog,
                armed_receipt=replace(receipt, signature_b64="AAAA"),
                engine_certificate_fingerprint=_ENGINE_CERT,
                post_check=_passing_check,
                confirm_nonce=_CONFIRM_NONCE,
            )

        self.assertEqual(caught.exception.code, "NETCONF_RUNNING_ARMED_RECEIPT_INVALID")
        self.assertEqual(transport.operations, [])

    async def test_edit_response_loss_uses_watchdog_rollback_without_discard(self) -> None:
        capabilities = NetconfCapabilities(False, False, False, writable_running=True)
        record = self._record()
        receipt = self.watchdog.arm(record, engine_certificate_fingerprint=_ENGINE_CERT)
        self.adapter.snapshot_hash = _AFTER
        plan = self._plan(record, capabilities)
        session, transport = await self._open(capabilities, blocked={"edit-config"})
        executor = NetconfWritableRunningWriteExecutor(
            session,
            limits=NetconfWriteExecutorLimits(rpc_timeout_seconds=0.2),
            clock=lambda: _NOW,
        )

        with self.assertRaises(WritableRunningWriteError) as caught:
            await executor.execute(
                plan,
                _CONFIG,
                watchdog=self.watchdog,
                armed_receipt=receipt,
                engine_certificate_fingerprint=_ENGINE_CERT,
                post_check=_passing_check,
                confirm_nonce=_CONFIRM_NONCE,
            )

        self.assertEqual(caught.exception.result.status, WritableRunningWriteStatus.WATCHDOG_ARMED)
        self.assertNotIn("discard-changes", transport.operations)
        self.assertNotIn("commit", transport.operations)
        rollback = self.watchdog.expire(record.arm_id, force=True)
        self.assertEqual(rollback.state, WatchdogState.ROLLED_BACK)
        self.assertEqual(self.adapter.rollback_calls, 1)


async def _passing_check() -> NetconfWriteCheckResult:
    return NetconfWriteCheckResult(True, _EVIDENCE)


if __name__ == "__main__":
    unittest.main()
