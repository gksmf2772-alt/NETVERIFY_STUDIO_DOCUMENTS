from __future__ import annotations

import asyncio
import hashlib
import json
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from xml.etree import ElementTree as ET

from netverify.netconf import (
    NETCONF_BASE_1_0,
    NETCONF_BASE_1_1,
    NETCONF_CANDIDATE_CAPABILITY,
    NETCONF_CONFIRMED_COMMIT_CAPABILITY,
    NETCONF_EOM,
    NETCONF_ROLLBACK_ON_ERROR_CAPABILITY,
    NETCONF_SSH_PORT,
    NETCONF_SSH_SUBSYSTEM,
    NETCONF_VALIDATE_CAPABILITY,
    NETCONF_XML_NAMESPACE,
    NetconfCandidateWriteExecutor,
    NetconfCapabilities,
    NetconfFramingCodec,
    NetconfRollbackCheckResult,
    NetconfSession,
    NetconfSshContext,
    NetconfWriteCheckResult,
    NetconfWriteExecutionError,
    NetconfWriteExecutionStatus,
    NetconfWriteExecutorLimits,
    NetconfWritePath,
    NetconfWritePlan,
    NetconfWriteRequest,
    NetconfWriteTaskCancelled,
    build_write_plan,
    calculate_capabilities_hash,
    calculate_write_context_hash,
    derive_netconf_write_capabilities,
)

_FIXTURE_DIR = Path(__file__).parent / "fixtures" / "netconf"
_ROOT = Path(__file__).parents[1]
_PROFILE_PATH = Path(__file__).parent / "cases" / "netconf-write-executor-profile.json"
_NOW = datetime(2026, 7, 30, 5, 0, tzinfo=timezone.utc)  # noqa: UP017
_ENDPOINT_ID = "endpoint-netconf-write-001"
_CONFIG = (
    b'<system xmlns="urn:netverify:fixture:system"><hostname>nv-write-fixture</hostname></system>'
)
_HASH_A = "a" * 64
_HASH_C = "c" * 64
_HASH_D = "d" * 64
_HASH_E = "e" * 64
_HASH_F = "f" * 64


def _hello_payload(name: str) -> bytes:
    wire = (_FIXTURE_DIR / name).read_bytes()
    if not wire.endswith(NETCONF_EOM):
        raise AssertionError(f"{name} is not an EOM-framed hello")
    return wire[: -len(NETCONF_EOM)]


def _server_hello_payload(capabilities: NetconfCapabilities) -> bytes:
    values = [NETCONF_BASE_1_0, NETCONF_BASE_1_1]
    if capabilities.candidate:
        values.append(NETCONF_CANDIDATE_CAPABILITY)
    if capabilities.confirmed_commit:
        values.append(NETCONF_CONFIRMED_COMMIT_CAPABILITY)
    if capabilities.validate:
        values.append(NETCONF_VALIDATE_CAPABILITY)
    if capabilities.rollback_on_error:
        values.append(NETCONF_ROLLBACK_ON_ERROR_CAPABILITY)
    capability_xml = "".join(f"<capability>{value}</capability>" for value in values)
    return (
        f'<hello xmlns="{NETCONF_XML_NAMESPACE}"><capabilities>{capability_xml}'
        "</capabilities><session-id>701</session-id></hello>"
    ).encode()


def _local_name(name: str) -> str:
    return name.rsplit("}", 1)[-1]


def _request_label(payload: bytes) -> str:
    root = ET.fromstring(payload)
    operation = next(iter(root))
    name = _local_name(operation.tag)
    if name == "commit":
        children = {_local_name(child.tag) for child in operation}
        if "confirmed" in children:
            return "confirmed-commit"
        if "persist-id" in children:
            return "confirm-commit"
    return name


def _reply(message_id: str, *, rpc_error: bool) -> bytes:
    if rpc_error:
        result = (
            "<rpc-error><error-type>protocol</error-type>"
            "<error-tag>operation-failed</error-tag>"
            "<error-severity>error</error-severity>"
            "<error-message>scripted write rejection</error-message></rpc-error>"
        )
    else:
        result = "<ok/>"
    return (
        f'<rpc-reply xmlns="{NETCONF_XML_NAMESPACE}" message-id="{message_id}">{result}</rpc-reply>'
    ).encode()


class ScriptedWriteTransport:
    def __init__(
        self,
        capabilities: NetconfCapabilities,
        *,
        rpc_error_labels: set[str] | None = None,
        blocked_reply_labels: set[str] | None = None,
    ) -> None:
        self.context = NetconfSshContext(
            endpoint_id=_ENDPOINT_ID,
            remote_host="192.0.2.20",
            remote_port=NETCONF_SSH_PORT,
            subsystem=NETCONF_SSH_SUBSYSTEM,
            host_key_verified=True,
            host_key_fingerprint="SHA256:write-fixture-host-key",
            authenticated=True,
            credential_ref="credential-ref:write-test-only",
        )
        self.opened_subsystems: list[str] = []
        self.writes: list[bytes] = []
        self.requests: list[bytes] = []
        self.operations: list[str] = []
        self.close_calls = 0
        self._rpc_error_labels = rpc_error_labels or set()
        self._blocked_reply_labels = blocked_reply_labels or set()
        self._reads: asyncio.Queue[bytes] = asyncio.Queue()
        self._server = NetconfFramingCodec()
        self._reads.put_nowait(self._server.encode_hello(_server_hello_payload(capabilities)))

    async def open_subsystem(self, subsystem: str) -> None:
        self.opened_subsystems.append(subsystem)

    async def read(self, max_bytes: int) -> bytes:
        del max_bytes
        return await self._reads.get()

    async def write(self, data: bytes) -> None:
        self.writes.append(bytes(data))
        for message in self._server.feed(data):
            if message.is_hello:
                continue
            if message.message_id is None:
                raise AssertionError("scripted request has no message-id")
            self.requests.append(message.payload)
            label = _request_label(message.payload)
            self.operations.append(label)
            if label in self._blocked_reply_labels:
                continue
            self._reads.put_nowait(
                self._server.encode_message(
                    _reply(
                        message.message_id,
                        rpc_error=label in self._rpc_error_labels,
                    )
                )
            )

    async def close(self) -> None:
        self.close_calls += 1


def _capabilities(
    *,
    validate: bool = True,
    rollback_on_error: bool = False,
) -> NetconfCapabilities:
    return NetconfCapabilities(
        candidate=True,
        confirmed_commit=True,
        cancel_commit=True,
        validate=validate,
        rollback_on_error=rollback_on_error,
    )


def _plan(
    approved_config: bytes = _CONFIG,
    *,
    capabilities: NetconfCapabilities | None = None,
    lock_candidate: bool = True,
) -> NetconfWritePlan:
    selected_capabilities = capabilities or _capabilities()
    request = NetconfWriteRequest(
        path=NetconfWritePath.CANDIDATE_CONFIRMED,
        target_device_id=_ENDPOINT_ID,
        target_allowed=True,
        lab_opt_in=True,
        schema_hash=_HASH_A,
        fixture_hash=hashlib.sha256(approved_config).hexdigest(),
        before_snapshot_hash=_HASH_C,
        scenario_hash=_HASH_D,
        parameter_hash=_HASH_E,
        inventory_hash=_HASH_F,
        policy_hash="0" * 64,
        approval_binding_hash=None,
        approval_expires_at=_NOW + timedelta(minutes=10),
        confirmed_timeout_seconds=120,
        lock_candidate=lock_candidate,
    )
    request = replace(
        request,
        approval_binding_hash=calculate_write_context_hash(request),
    )
    return build_write_plan(request, selected_capabilities, now=_NOW)


async def _open(
    *,
    capabilities: NetconfCapabilities | None = None,
    rpc_error_labels: set[str] | None = None,
    blocked_reply_labels: set[str] | None = None,
    limits: NetconfWriteExecutorLimits | None = None,
) -> tuple[
    NetconfCandidateWriteExecutor,
    NetconfSession,
    ScriptedWriteTransport,
]:
    selected_capabilities = capabilities or _capabilities()
    transport = ScriptedWriteTransport(
        selected_capabilities,
        rpc_error_labels=rpc_error_labels,
        blocked_reply_labels=blocked_reply_labels,
    )
    session = NetconfSession(
        transport,
        _hello_payload("client-hello-base11.wire"),
    )
    await session.start()
    return (
        NetconfCandidateWriteExecutor(
            session,
            limits=limits,
            clock=lambda: _NOW,
        ),
        session,
        transport,
    )


async def _passing_post_check() -> NetconfWriteCheckResult:
    return NetconfWriteCheckResult(passed=True, evidence_hash=_HASH_E)


async def _wait_until(predicate: object, *, turns: int = 200) -> None:
    for _ in range(turns):
        if predicate():  # type: ignore[operator]
            return
        await asyncio.sleep(0)
    raise AssertionError("condition did not become true")


class NetconfWriteExecutorTests(unittest.IsolatedAsyncioTestCase):
    def test_executable_profile_binds_write_sources_tests_and_fixtures(self) -> None:
        profile = json.loads(_PROFILE_PATH.read_text(encoding="utf-8"))

        self.assertEqual(profile["schema_version"], "netconf-write-executor-profile/v1")
        self.assertEqual(
            NetconfWriteExecutorLimits(**profile["limits"]),
            NetconfWriteExecutorLimits(),
        )
        for binding in profile["source_bindings"]:
            path = _ROOT / binding["path"]
            self.assertEqual(
                hashlib.sha256(path.read_bytes()).hexdigest(),
                binding["sha256"],
            )
        manifest = profile["fixture_manifest"]
        self.assertEqual(
            hashlib.sha256((_ROOT / manifest["path"]).read_bytes()).hexdigest(),
            manifest["sha256"],
        )
        self.assertFalse(profile["network_side_effects"])
        self.assertFalse(profile["device_side_effects"])

    async def test_happy_path_uses_exact_candidate_confirmed_sequence(self) -> None:
        capabilities = _capabilities()
        executor, session, transport = await _open(capabilities=capabilities)
        plan = _plan(capabilities=capabilities)

        result = await executor.execute(
            plan,
            _CONFIG,
            post_check=_passing_post_check,
        )

        self.assertEqual(
            transport.operations,
            [
                "lock",
                "edit-config",
                "validate",
                "confirmed-commit",
                "confirm-commit",
                "unlock",
            ],
        )
        self.assertEqual(result.status, NetconfWriteExecutionStatus.CONFIRMED)
        self.assertTrue(result.unlock_succeeded)
        self.assertEqual(result.lock_release_mechanism, "unlock-rpc")
        self.assertFalse(result.confirmed_commit_active)
        self.assertFalse(result.confirmed_commit_outcome_unknown)
        self.assertEqual(result.config_sha256, hashlib.sha256(_CONFIG).hexdigest())
        self.assertEqual(result.post_check_evidence_hash, _HASH_E)
        self.assertNotIn("nv-write-fixture", repr(result))
        edit_request = transport.requests[1]
        self.assertIn(_CONFIG, edit_request)
        self.assertIn(b"<error-option>stop-on-error</error-option>", edit_request)
        self.assertIn(plan.persist_id.encode(), transport.requests[3])
        self.assertIn(plan.persist_id.encode(), transport.requests[4])
        self.assertEqual(
            len({step.message_id for step in result.steps}),
            len(result.steps),
        )
        await session.close()

    async def test_global_shared_happy_path_does_not_lock_or_unlock_candidate(self) -> None:
        executor, session, transport = await _open()

        result = await executor.execute(
            _plan(lock_candidate=False),
            _CONFIG,
            post_check=_passing_post_check,
        )

        self.assertEqual(
            transport.operations,
            ["edit-config", "validate", "confirmed-commit", "confirm-commit"],
        )
        self.assertEqual(result.status, NetconfWriteExecutionStatus.CONFIRMED)
        self.assertFalse(result.lock_candidate)
        self.assertFalse(result.unlock_attempted)
        self.assertFalse(result.unlock_succeeded)
        self.assertIsNone(result.lock_release_mechanism)
        await session.close()

    async def test_validate_is_skipped_only_when_live_peer_does_not_advertise_it(
        self,
    ) -> None:
        capabilities = _capabilities(validate=False)
        executor, session, transport = await _open(capabilities=capabilities)

        result = await executor.execute(
            _plan(capabilities=capabilities),
            _CONFIG,
            post_check=_passing_post_check,
        )

        self.assertEqual(
            transport.operations,
            [
                "lock",
                "edit-config",
                "confirmed-commit",
                "confirm-commit",
                "unlock",
            ],
        )
        self.assertNotIn(b"<test-option>", transport.requests[1])
        self.assertEqual(result.status, NetconfWriteExecutionStatus.CONFIRMED)
        await session.close()

    async def test_rollback_on_error_is_used_only_when_advertised(self) -> None:
        capabilities = _capabilities(rollback_on_error=True)
        executor, session, transport = await _open(capabilities=capabilities)

        await executor.execute(
            _plan(capabilities=capabilities),
            _CONFIG,
            post_check=_passing_post_check,
        )

        self.assertIn(
            b"<error-option>rollback-on-error</error-option>",
            transport.requests[1],
        )
        await session.close()

    async def test_live_capabilities_and_approved_target_are_rechecked_before_wire(
        self,
    ) -> None:
        live_capabilities = _capabilities(validate=False)
        executor, session, transport = await _open(capabilities=live_capabilities)
        approved = _plan(capabilities=_capabilities(validate=True))

        with self.assertRaises(NetconfWriteExecutionError) as capability_error:
            await executor.execute(
                approved,
                _CONFIG,
                post_check=_passing_post_check,
            )
        self.assertEqual(
            capability_error.exception.code,
            "NETCONF_WRITE_CAPABILITIES_CHANGED",
        )
        self.assertEqual(len(transport.writes), 1)

        mismatched_target = replace(
            _plan(capabilities=live_capabilities),
            target_device_id="another-endpoint",
        )
        with self.assertRaises(NetconfWriteExecutionError) as target_error:
            await executor.execute(
                mismatched_target,
                _CONFIG,
                post_check=_passing_post_check,
            )
        self.assertEqual(target_error.exception.code, "NETCONF_WRITE_TARGET_MISMATCH")
        self.assertEqual(len(transport.writes), 1)
        await session.close()

    async def test_exact_fixture_and_safe_xml_are_required_before_wire(self) -> None:
        executor, session, transport = await _open()
        with self.assertRaises(NetconfWriteExecutionError) as mismatch:
            await executor.execute(
                _plan(),
                _CONFIG + b" ",
                post_check=_passing_post_check,
            )
        self.assertEqual(
            mismatch.exception.code,
            "NETCONF_WRITE_FIXTURE_HASH_MISMATCH",
        )

        unsafe_inputs = (
            (
                b'<!DOCTYPE x [<!ENTITY y "z">]><x xmlns="urn:test">&y;</x>',
                "NETCONF_WRITE_CONFIG_DTD_FORBIDDEN",
            ),
            (
                b'<x xmlns="urn:test">',
                "NETCONF_WRITE_CONFIG_XML_INVALID",
            ),
            (
                b"<x>value</x>",
                "NETCONF_WRITE_CONFIG_NAMESPACE_REQUIRED",
            ),
            (
                (f'<edit-config xmlns="{NETCONF_XML_NAMESPACE}"/>').encode(),
                "NETCONF_WRITE_CONFIG_PROTOCOL_ELEMENT_FORBIDDEN",
            ),
        )
        for unsafe, expected_code in unsafe_inputs:
            with self.subTest(expected_code=expected_code):
                with self.assertRaises(NetconfWriteExecutionError) as caught:
                    await executor.execute(
                        _plan(unsafe),
                        unsafe,
                        post_check=_passing_post_check,
                    )
                self.assertEqual(caught.exception.code, expected_code)
        self.assertEqual(len(transport.writes), 1)
        await session.close()

    async def test_expired_approval_and_config_limit_block_before_wire(self) -> None:
        limits = NetconfWriteExecutorLimits(max_config_bytes=len(_CONFIG) - 1)
        executor, session, transport = await _open(limits=limits)
        expired = replace(
            _plan(),
            approval_expires_at=_NOW,
        )
        with self.assertRaises(NetconfWriteExecutionError) as expiry:
            await executor.execute(
                expired,
                _CONFIG,
                post_check=_passing_post_check,
            )
        self.assertEqual(expiry.exception.code, "NETCONF_WRITE_APPROVAL_EXPIRED")

        with self.assertRaises(NetconfWriteExecutionError) as size:
            await executor.execute(
                _plan(),
                _CONFIG,
                post_check=_passing_post_check,
            )
        self.assertEqual(size.exception.code, "NETCONF_WRITE_CONFIG_SIZE_LIMIT")
        self.assertEqual(len(transport.writes), 1)
        await session.close()

    async def test_validate_failure_discards_candidate_and_unlocks(self) -> None:
        executor, session, transport = await _open(
            rpc_error_labels={"validate"},
        )

        with self.assertRaises(NetconfWriteExecutionError) as caught:
            await executor.execute(
                _plan(),
                _CONFIG,
                post_check=_passing_post_check,
            )

        result = caught.exception.result
        assert result is not None
        self.assertEqual(caught.exception.code, "NETCONF_WRITE_RPC_REJECTED")
        self.assertEqual(
            transport.operations,
            ["lock", "edit-config", "validate", "discard-changes", "unlock"],
        )
        self.assertTrue(result.unlock_succeeded)
        self.assertFalse(result.confirmed_commit_active)
        self.assertTrue(all(step.cleanup for step in result.steps[-2:]))
        await session.close()

    async def test_global_shared_failure_does_not_discard_or_unlock_candidate(self) -> None:
        executor, session, transport = await _open(
            rpc_error_labels={"validate"},
        )

        with self.assertRaises(NetconfWriteExecutionError) as caught:
            await executor.execute(
                _plan(lock_candidate=False),
                _CONFIG,
                post_check=_passing_post_check,
            )

        result = caught.exception.result
        assert result is not None
        self.assertEqual(caught.exception.code, "NETCONF_WRITE_RPC_REJECTED")
        self.assertEqual(transport.operations, ["edit-config", "validate"])
        self.assertFalse(result.lock_candidate)
        self.assertFalse(result.unlock_attempted)
        self.assertFalse(result.unlock_succeeded)
        self.assertFalse(result.confirmed_commit_active)
        await session.close()

    async def test_post_check_rejection_cancels_discards_and_unlocks(self) -> None:
        executor, session, transport = await _open()

        async def reject() -> NetconfWriteCheckResult:
            return NetconfWriteCheckResult(passed=False, evidence_hash=_HASH_E)

        with self.assertRaises(NetconfWriteExecutionError) as caught:
            await executor.execute(
                _plan(),
                _CONFIG,
                post_check=reject,
            )

        result = caught.exception.result
        assert result is not None
        self.assertEqual(
            transport.operations,
            [
                "lock",
                "edit-config",
                "validate",
                "confirmed-commit",
                "cancel-commit",
                "discard-changes",
                "unlock",
            ],
        )
        self.assertEqual(caught.exception.code, "NETCONF_WRITE_POST_CHECK_REJECTED")
        self.assertFalse(result.confirmed_commit_active)
        self.assertTrue(result.unlock_succeeded)
        await session.close()

    async def test_controlled_cancel_after_post_check_runs_full_cleanup(self) -> None:
        executor, session, transport = await _open()
        cancel_event = asyncio.Event()

        async def pass_then_cancel() -> NetconfWriteCheckResult:
            cancel_event.set()
            return NetconfWriteCheckResult(passed=True, evidence_hash=_HASH_E)

        with self.assertRaises(NetconfWriteExecutionError) as caught:
            await executor.execute(
                _plan(),
                _CONFIG,
                post_check=pass_then_cancel,
                cancel_event=cancel_event,
            )

        result = caught.exception.result
        assert result is not None
        self.assertEqual(caught.exception.code, "NETCONF_WRITE_CANCELLED")
        self.assertEqual(result.status, NetconfWriteExecutionStatus.CANCELLED)
        self.assertEqual(
            transport.operations[-3:],
            ["cancel-commit", "discard-changes", "unlock"],
        )
        self.assertTrue(result.unlock_succeeded)
        await session.close()

    async def test_task_cancel_during_confirmed_commit_records_unknown_outcome(
        self,
    ) -> None:
        executor, session, transport = await _open(
            blocked_reply_labels={"confirmed-commit"},
        )
        task = asyncio.create_task(
            executor.execute(
                _plan(),
                _CONFIG,
                post_check=_passing_post_check,
            )
        )
        await _wait_until(lambda: "confirmed-commit" in transport.operations)

        task.cancel()
        with self.assertRaises(NetconfWriteTaskCancelled) as caught:
            await task

        result = caught.exception.result
        self.assertEqual(result.status, NetconfWriteExecutionStatus.CANCELLED)
        self.assertTrue(result.confirmed_commit_outcome_unknown)
        self.assertTrue(result.session_terminated)
        self.assertTrue(result.unlock_attempted)
        self.assertFalse(result.unlock_succeeded)
        self.assertEqual(result.lock_release_mechanism, "session-termination")
        self.assertEqual(transport.close_calls, 1)
        self.assertNotEqual(session.state.value, "open")

    async def test_cleanup_failures_do_not_prevent_final_unlock_attempt(self) -> None:
        executor, session, transport = await _open(
            rpc_error_labels={
                "confirm-commit",
                "cancel-commit",
                "discard-changes",
            },
        )

        with self.assertRaises(NetconfWriteExecutionError) as caught:
            await executor.execute(
                _plan(),
                _CONFIG,
                post_check=_passing_post_check,
            )

        result = caught.exception.result
        assert result is not None
        self.assertEqual(
            transport.operations[-4:],
            ["confirm-commit", "cancel-commit", "discard-changes", "unlock"],
        )
        self.assertEqual(caught.exception.code, "NETCONF_WRITE_RPC_REJECTED")
        self.assertTrue(result.unlock_attempted)
        self.assertTrue(result.unlock_succeeded)
        self.assertTrue(result.confirmed_commit_active)
        await session.close()

    async def test_unlock_failure_terminates_session_to_release_lock(self) -> None:
        executor, session, transport = await _open(
            rpc_error_labels={"unlock"},
        )

        with self.assertRaises(NetconfWriteExecutionError) as caught:
            await executor.execute(
                _plan(),
                _CONFIG,
                post_check=_passing_post_check,
            )

        result = caught.exception.result
        assert result is not None
        self.assertEqual(caught.exception.code, "NETCONF_WRITE_UNLOCK_FAILED")
        self.assertTrue(result.unlock_attempted)
        self.assertFalse(result.unlock_succeeded)
        self.assertTrue(result.session_terminated)
        self.assertEqual(result.lock_release_mechanism, "session-termination")
        self.assertEqual(transport.close_calls, 1)
        self.assertNotEqual(session.state.value, "open")

    async def test_timeout_probe_terminates_then_verifies_exact_before_state(
        self,
    ) -> None:
        executor, _, transport = await _open()
        slept: list[float] = []
        expected_arguments: list[str] = []

        async def sleeper(seconds: float) -> None:
            slept.append(seconds)

        async def rollback_check(
            expected_before_hash: str,
        ) -> NetconfRollbackCheckResult:
            expected_arguments.append(expected_before_hash)
            return NetconfRollbackCheckResult(
                observed_snapshot_hash=_HASH_C,
                evidence_hash=_HASH_F,
            )

        result = await executor.verify_timeout_rollback(
            _plan(),
            _CONFIG,
            rollback_check=rollback_check,
            sleeper=sleeper,
        )

        self.assertEqual(
            transport.operations,
            ["lock", "edit-config", "validate", "confirmed-commit"],
        )
        self.assertEqual(slept, [125.0])
        self.assertEqual(expected_arguments, [_HASH_C])
        self.assertEqual(
            result.status,
            NetconfWriteExecutionStatus.TIMEOUT_ROLLBACK_VERIFIED,
        )
        self.assertTrue(result.rollback_verified)
        self.assertEqual(result.observed_rollback_snapshot_hash, _HASH_C)
        self.assertEqual(result.lock_release_mechanism, "session-termination")
        self.assertFalse(result.unlock_attempted)
        self.assertFalse(result.confirmed_commit_active)
        self.assertFalse(result.confirmed_commit_outcome_unknown)
        self.assertEqual(transport.close_calls, 1)

    async def test_timeout_probe_rejects_wrong_restored_state(self) -> None:
        executor, _, transport = await _open()

        async def sleeper(seconds: float) -> None:
            del seconds

        async def wrong_state(expected_before_hash: str) -> NetconfRollbackCheckResult:
            del expected_before_hash
            return NetconfRollbackCheckResult(
                observed_snapshot_hash="1" * 64,
                evidence_hash=_HASH_F,
            )

        with self.assertRaises(NetconfWriteExecutionError) as caught:
            await executor.verify_timeout_rollback(
                _plan(),
                _CONFIG,
                rollback_check=wrong_state,
                sleeper=sleeper,
            )

        result = caught.exception.result
        assert result is not None
        self.assertEqual(
            caught.exception.code,
            "NETCONF_TIMEOUT_ROLLBACK_STATE_MISMATCH",
        )
        self.assertFalse(result.rollback_verified)
        self.assertEqual(result.observed_rollback_snapshot_hash, "1" * 64)
        self.assertTrue(result.session_terminated)
        self.assertEqual(transport.close_calls, 1)

    async def test_capability_derivation_and_hash_are_deterministic(self) -> None:
        capabilities = _capabilities(rollback_on_error=True)
        _, session, _ = await _open(capabilities=capabilities)
        hello = session.peer_hello
        assert hello is not None

        self.assertEqual(derive_netconf_write_capabilities(hello), capabilities)
        self.assertEqual(
            calculate_capabilities_hash(hello.capabilities),
            hashlib.sha256(
                json.dumps(
                    sorted(hello.capabilities),
                    ensure_ascii=False,
                    separators=(",", ":"),
                ).encode("utf-8")
            ).hexdigest(),
        )
        await session.close()


if __name__ == "__main__":
    unittest.main()
