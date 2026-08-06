from __future__ import annotations

import hashlib
import json
import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from netverify.security import SecretValue
from netverify.snmp import (
    SnmpExchange,
    SnmpLegacyPolicy,
    SnmpManager,
    SnmpMessage,
    SnmpMockAgent,
    SnmpPduType,
    SnmpSetApproval,
    SnmpSetExecutionError,
    SnmpSetExecutor,
    SnmpSetPlan,
    SnmpSetRule,
    SnmpTarget,
    SnmpV3Manager,
    SnmpV3MockAgent,
    SnmpV3Target,
    SnmpVarBind,
    SnmpVersion,
    SqliteUsmSaltStore,
    UdpSnmpTransport,
    UsmCredentials,
    UsmEngineState,
    integer_value,
    parse_oid,
    sign_legacy_policy,
    snmp_value_fingerprint,
)

_ROOT = Path(__file__).parents[1]
_PROFILE_PATH = Path(__file__).parent / "cases" / "snmp-set-profile.json"
_NOW_NS = 1_783_636_200_000_000_000
_WRITABLE_OID = parse_oid("1.3.6.1.4.1.55555.1.0")
_SECOND_OID = parse_oid("1.3.6.1.4.1.55555.2.0")
_ENGINE_ID = bytes.fromhex("80004fb8054e56532d5345542d31")


class _IntSequence:
    def __init__(self, start: int) -> None:
        self.value = start

    def __call__(self) -> int:
        result = self.value
        self.value += 1
        return result


class _DropSetResponseTransport:
    def __init__(self) -> None:
        self._inner = UdpSnmpTransport()
        self.set_attempts = 0

    async def request(self, payload, target):
        from netverify.snmp import decode_message

        request = decode_message(payload)
        response = await self._inner.request(payload, target)
        if request.pdu_type is SnmpPduType.SET_REQUEST:
            self.set_attempts += 1
            raise TimeoutError
        return response


class _NeverTransport:
    async def request(self, payload, target):
        raise AssertionError("preflight failure must not perform network I/O")


class _FaultySetManager(SnmpManager):
    def __init__(self, target: SnmpTarget) -> None:
        super().__init__(target, _NeverTransport())
        self.state = (SnmpVarBind(_WRITABLE_OID, integer_value(1)),)
        self.set_attempts = 0

    async def get(self, oids):
        del oids
        response = SnmpMessage(
            version=self.target.version,
            community=self.target.community,
            pdu_type=SnmpPduType.RESPONSE,
            request_id=1,
            error_status=0,
            error_index=0,
            varbinds=self.state,
            raw=b"fault-injection",
        )
        return SnmpExchange("GET", 1, response, 0, None)

    async def _set_once(self, varbinds):
        self.set_attempts += 1
        if self.set_attempts == 1:
            self.state = (SnmpVarBind(_WRITABLE_OID, integer_value(99)),)
        else:
            self.state = varbinds
        response = SnmpMessage(
            version=self.target.version,
            community=self.target.community,
            pdu_type=SnmpPduType.RESPONSE,
            request_id=2,
            error_status=0,
            error_index=0,
            varbinds=varbinds,
            raw=b"fault-injection",
        )
        return SnmpExchange("SET", 2, response, 0, None)


def _credentials() -> UsmCredentials:
    return UsmCredentials(
        b"operator",
        SecretValue("auth-password-256"),
        SecretValue("privacy-password-128"),
    )


def _plan(
    host: str,
    port: int,
    *,
    changes: tuple[SnmpVarBind, ...] | None = None,
) -> SnmpSetPlan:
    active_changes = changes or (SnmpVarBind(_WRITABLE_OID, integer_value(2)),)
    return SnmpSetPlan(
        action_id="set-reversible-test-scalar",
        target_host=host,
        target_port=port,
        changes=active_changes,
        rules=tuple(
            SnmpSetRule(
                change.oid,
                change.value.tag,
                (snmp_value_fingerprint(change.value),),
            )
            for change in active_changes
        ),
        impact_plan="Change only the isolated reversible test scalar.",
        recovery_plan="Write the exact before-state and verify it with GET.",
    )


def _approval(plan: SnmpSetPlan) -> SnmpSetApproval:
    return SnmpSetApproval(
        approval_id="approval-snmp-set-1",
        plan_hash=plan.plan_hash,
        approver="lab-owner",
        issued_at_ns=_NOW_NS - 1_000,
        expires_at_ns=_NOW_NS + 1_000_000,
        rollback_approved=True,
        no_auto_retry=True,
    )


def _legacy_policy(
    private_key: Ed25519PrivateKey,
) -> SnmpLegacyPolicy:
    return sign_legacy_policy(
        policy_id="legacy-lab-policy-1",
        allowed_target_cidr="127.0.0.0/8",
        allowed_versions=("v1", "v2c"),
        secret_policy_id="secret-policy-community-ref-only",
        warning_acknowledged=True,
        issued_at_ns=_NOW_NS - 1_000,
        expires_at_ns=_NOW_NS + 1_000_000,
        private_key=private_key,
    )


class SnmpSetLoopbackTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._temporary_directory = TemporaryDirectory()
        root = Path(self._temporary_directory.name).resolve()
        self.manager_salts = SqliteUsmSaltStore(root / "manager-salts.sqlite3", initial_salt=1)
        self.agent_salts = SqliteUsmSaltStore(root / "agent-salts.sqlite3", initial_salt=100)
        self.community_agent = await SnmpMockAgent.start(
            {
                _WRITABLE_OID: integer_value(1),
                _SECOND_OID: integer_value(10),
            },
            community=b"private",
            writable_oids=(_WRITABLE_OID,),
        )
        self.v3_agent = await SnmpV3MockAgent.start(
            {
                _WRITABLE_OID: integer_value(1),
                _SECOND_OID: integer_value(10),
            },
            credentials=_credentials(),
            engine=UsmEngineState(_ENGINE_ID, 1, 50),
            salt_store=self.agent_salts,
            writable_oids=(_WRITABLE_OID,),
        )
        self.policy_key = Ed25519PrivateKey.generate()
        self.executor = SnmpSetExecutor(
            clock_ns=lambda: _NOW_NS,
            legacy_policy_public_key=self.policy_key.public_key(),
        )

    async def asyncTearDown(self) -> None:
        await self.community_agent.close()
        await self.v3_agent.close()
        self.manager_salts.close()
        self.agent_salts.close()
        self._temporary_directory.cleanup()

    def _community_manager(self, version, transport=None):
        host, port = self.community_agent.local_address
        return SnmpManager(
            SnmpTarget(host, port, version, b"private", timeout_seconds=0.5),
            transport or UdpSnmpTransport(),
            request_id_factory=_IntSequence(10),
        )

    def _v3_manager(self):
        host, port = self.v3_agent.local_address
        return SnmpV3Manager(
            SnmpV3Target(host, port, _credentials(), timeout_seconds=0.5),
            UdpSnmpTransport(),
            self.manager_salts,
            request_id_factory=_IntSequence(100),
            message_id_factory=_IntSequence(1000),
        )

    async def test_v2c_set_requires_signed_policy_and_verifies_before_after(self) -> None:
        manager = self._community_manager(SnmpVersion.V2C)
        plan = _plan(manager.target.host, manager.target.port)

        result = await self.executor.execute(
            plan,
            _approval(plan),
            manager,
            legacy_policy=_legacy_policy(self.policy_key),
        )

        self.assertEqual(result.outcome, "APPLIED")
        self.assertEqual(result.before[0].value.value, 1)
        self.assertEqual(result.after[0].value.value, 2)
        self.assertEqual(result.primary_set_attempts, 1)
        self.assertEqual(result.rollback_attempts, 0)
        self.assertEqual(self.community_agent.stats.set_requests, 1)

    async def test_v1_and_v3_set_use_the_same_safe_executor(self) -> None:
        v1_manager = self._community_manager(SnmpVersion.V1)
        v1_plan = _plan(v1_manager.target.host, v1_manager.target.port)
        v1_result = await self.executor.execute(
            v1_plan,
            _approval(v1_plan),
            v1_manager,
            legacy_policy=_legacy_policy(self.policy_key),
        )
        self.assertEqual(v1_result.outcome, "APPLIED")

        v3_manager = self._v3_manager()
        v3_plan = _plan(v3_manager.target.host, v3_manager.target.port)
        v3_result = await self.executor.execute(
            v3_plan,
            _approval(v3_plan),
            v3_manager,
        )
        self.assertEqual(v3_result.outcome, "APPLIED")
        self.assertEqual(self.v3_agent.stats.set_requests, 1)

    async def test_missing_or_tampered_legacy_policy_fails_before_network(self) -> None:
        manager = self._community_manager(SnmpVersion.V2C)
        plan = _plan(manager.target.host, manager.target.port)
        before = self.community_agent.stats.datagrams_received

        with self.assertRaises(SnmpSetExecutionError) as missing:
            await self.executor.execute(plan, _approval(plan), manager)
        self.assertEqual(missing.exception.code, "SNMP_LEGACY_POLICY_REQUIRED")

        policy = _legacy_policy(self.policy_key)
        tampered = replace(policy, signature=b"\x00" * 64)
        with self.assertRaises(SnmpSetExecutionError) as invalid:
            await self.executor.execute(
                plan,
                _approval(plan),
                manager,
                legacy_policy=tampered,
            )
        self.assertEqual(invalid.exception.code, "SNMP_LEGACY_SIGNATURE_INVALID")
        self.assertEqual(self.community_agent.stats.datagrams_received, before)

    async def test_expired_or_hash_mismatched_approval_fails_before_network(self) -> None:
        manager = self._community_manager(SnmpVersion.V2C)
        plan = _plan(manager.target.host, manager.target.port)
        before = self.community_agent.stats.datagrams_received
        policy = _legacy_policy(self.policy_key)

        expired = replace(
            _approval(plan),
            issued_at_ns=_NOW_NS - 2_000,
            expires_at_ns=_NOW_NS - 1_000,
        )
        with self.assertRaises(SnmpSetExecutionError) as expired_error:
            await self.executor.execute(plan, expired, manager, legacy_policy=policy)
        self.assertEqual(expired_error.exception.code, "SNMP_SET_APPROVAL_EXPIRED")

        mismatch = replace(_approval(plan), plan_hash="0" * 64)
        with self.assertRaises(SnmpSetExecutionError) as mismatch_error:
            await self.executor.execute(plan, mismatch, manager, legacy_policy=policy)
        self.assertEqual(mismatch_error.exception.code, "SNMP_SET_APPROVAL_HASH_MISMATCH")
        self.assertEqual(self.community_agent.stats.datagrams_received, before)

    async def test_set_timeout_is_not_retried_and_readback_proves_applied(self) -> None:
        transport = _DropSetResponseTransport()
        manager = self._community_manager(SnmpVersion.V2C, transport)
        plan = _plan(manager.target.host, manager.target.port)

        result = await self.executor.execute(
            plan,
            _approval(plan),
            manager,
            legacy_policy=_legacy_policy(self.policy_key),
        )

        self.assertEqual(result.outcome, "APPLIED_RESPONSE_LOST")
        self.assertTrue(result.response_lost)
        self.assertEqual(result.primary_set_attempts, 1)
        self.assertEqual(transport.set_attempts, 1)
        self.assertEqual(self.community_agent.stats.set_requests, 1)

    async def test_no_change_plan_reads_before_state_but_sends_no_set(self) -> None:
        manager = self._community_manager(SnmpVersion.V2C)
        plan = _plan(
            manager.target.host,
            manager.target.port,
            changes=(SnmpVarBind(_WRITABLE_OID, integer_value(1)),),
        )

        with self.assertRaises(SnmpSetExecutionError) as caught:
            await self.executor.execute(
                plan,
                _approval(plan),
                manager,
                legacy_policy=_legacy_policy(self.policy_key),
            )

        self.assertEqual(caught.exception.code, "SNMP_SET_NO_CHANGE")
        self.assertEqual(self.community_agent.stats.set_requests, 0)

    async def test_atomic_multi_varbind_error_keeps_before_state(self) -> None:
        manager = self._community_manager(SnmpVersion.V2C)
        changes = (
            SnmpVarBind(_WRITABLE_OID, integer_value(2)),
            SnmpVarBind(_SECOND_OID, integer_value(20)),
        )
        plan = _plan(manager.target.host, manager.target.port, changes=changes)

        with self.assertRaises(SnmpSetExecutionError) as caught:
            await self.executor.execute(
                plan,
                _approval(plan),
                manager,
                legacy_policy=_legacy_policy(self.policy_key),
            )

        self.assertEqual(caught.exception.code, "SNMP_SET_NOT_APPLIED")
        self.assertEqual(caught.exception.result.primary_set_attempts, 1)
        self.assertEqual(caught.exception.result.rollback_attempts, 0)
        self.assertEqual(
            tuple(varbind.value.value for varbind in caught.exception.result.after),
            (1, 10),
        )

    async def test_postcheck_mismatch_executes_exact_before_state_rollback_once(self) -> None:
        host, port = self.community_agent.local_address
        manager = _FaultySetManager(
            SnmpTarget(host, port, SnmpVersion.V2C, b"private"),
        )
        plan = _plan(host, port)

        with self.assertRaises(SnmpSetExecutionError) as caught:
            await self.executor.execute(
                plan,
                _approval(plan),
                manager,
                legacy_policy=_legacy_policy(self.policy_key),
            )

        self.assertEqual(caught.exception.code, "SNMP_SET_ROLLED_BACK")
        self.assertEqual(caught.exception.result.primary_set_attempts, 1)
        self.assertEqual(caught.exception.result.rollback_attempts, 1)
        self.assertTrue(caught.exception.result.rollback_verified)
        self.assertEqual(manager.set_attempts, 2)
        self.assertEqual(manager.state[0].value.value, 1)

    def test_profile_binds_set_source_and_tests(self) -> None:
        profile = json.loads(_PROFILE_PATH.read_text(encoding="utf-8"))
        bindings = {binding["path"]: binding["sha256"] for binding in profile["source_bindings"]}
        for path in (
            "src/netverify/snmp/set_policy.py",
            "src/netverify/snmp/set_executor.py",
            "src/netverify/snmp/manager.py",
            "src/netverify/snmp/mock_agent.py",
            "src/netverify/snmp/v3_manager.py",
            "src/netverify/snmp/v3_agent.py",
            "src/netverify/snmp/__init__.py",
            "tests/test_snmp_set.py",
        ):
            self.assertEqual(
                bindings[path],
                hashlib.sha256((_ROOT / path).read_bytes()).hexdigest(),
            )


if __name__ == "__main__":
    unittest.main()
