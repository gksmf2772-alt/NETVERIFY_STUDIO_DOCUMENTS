from __future__ import annotations

import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone

from netverify.domain import SafetyClass
from netverify.netconf import (
    NetconfCapabilities,
    NetconfWritePath,
    NetconfWriteRejected,
    NetconfWriteRequest,
    build_write_plan,
    calculate_write_context_hash,
    calculate_write_plan_context_hash,
)

_HASH_A = "a" * 64
_HASH_B = "b" * 64
_HASH_C = "c" * 64
_HASH_D = "d" * 64
_HASH_E = "e" * 64
_HASH_F = "f" * 64
_NOW = datetime(2026, 7, 30, 1, 0, tzinfo=timezone.utc)  # noqa: UP017


def _valid_request() -> NetconfWriteRequest:
    request = NetconfWriteRequest(
        path=NetconfWritePath.CANDIDATE_CONFIRMED,
        target_device_id="device-001",
        target_allowed=True,
        lab_opt_in=True,
        schema_hash=_HASH_A,
        fixture_hash=_HASH_B,
        before_snapshot_hash=_HASH_C,
        scenario_hash=_HASH_D,
        parameter_hash=_HASH_E,
        inventory_hash=_HASH_F,
        policy_hash="0" * 64,
        approval_binding_hash=None,
        approval_expires_at=_NOW + timedelta(minutes=5),
        confirmed_timeout_seconds=120,
    )
    return replace(
        request,
        approval_binding_hash=calculate_write_context_hash(request),
    )


def _valid_capabilities(*, validate: bool = True) -> NetconfCapabilities:
    return NetconfCapabilities(
        candidate=True,
        confirmed_commit=True,
        cancel_commit=True,
        validate=validate,
    )


def _issue_codes(error: NetconfWriteRejected) -> set[str]:
    return {issue.code for issue in error.issues}


class NetconfWritePolicyTests(unittest.TestCase):
    def test_capability_flags_require_exact_booleans(self) -> None:
        with self.assertRaises(TypeError):
            NetconfCapabilities(
                candidate=1,  # type: ignore[arg-type]
                confirmed_commit=True,
                cancel_commit=True,
            )

    def test_valid_candidate_confirmed_plan_is_deterministic(self) -> None:
        plan = build_write_plan(_valid_request(), _valid_capabilities(), now=_NOW)

        self.assertEqual(plan.path, NetconfWritePath.CANDIDATE_CONFIRMED)
        self.assertEqual(
            plan.operation_sequence,
            (
                "lock(candidate)",
                "edit-config(candidate)",
                "validate(candidate)",
                "confirmed-commit",
                "post-check(candidate)",
                "confirm-commit",
                "unlock(candidate)",
            ),
        )
        self.assertEqual(
            plan.failure_cleanup_sequence,
            (
                "cancel-commit(if-active)",
                "discard-changes(candidate)",
                "unlock(candidate)",
            ),
        )
        self.assertEqual(
            plan.safety_classes,
            frozenset({SafetyClass.CONFIGURATION_CHANGE}),
        )
        self.assertIn("timeout-rollback-check", plan.required_evidence)
        self.assertEqual(
            calculate_write_plan_context_hash(plan),
            plan.execution_context_hash,
        )

    def test_validate_is_only_planned_when_advertised(self) -> None:
        plan = build_write_plan(
            _valid_request(),
            _valid_capabilities(validate=False),
            now=_NOW,
        )
        self.assertNotIn("validate(candidate)", plan.operation_sequence)

    def test_global_shared_plan_omits_candidate_lock_and_global_cleanup(self) -> None:
        request = replace(_valid_request(), lock_candidate=False)
        request = replace(
            request,
            approval_binding_hash=calculate_write_context_hash(request),
        )

        plan = build_write_plan(request, _valid_capabilities(), now=_NOW)

        self.assertFalse(plan.lock_candidate)
        self.assertEqual(
            plan.operation_sequence,
            (
                "edit-config(candidate)",
                "validate(candidate)",
                "confirmed-commit",
                "post-check(candidate)",
                "confirm-commit",
            ),
        )
        self.assertEqual(
            plan.failure_cleanup_sequence,
            ("cancel-commit(if-active)",),
        )
        self.assertIn("global-shared-risk-approval", plan.required_evidence)

    def test_approval_is_bound_to_candidate_lock_mode(self) -> None:
        approved = _valid_request()

        with self.assertRaises(NetconfWriteRejected) as caught:
            build_write_plan(
                replace(approved, lock_candidate=False),
                _valid_capabilities(),
                now=_NOW,
            )

        self.assertIn("NETCONF_APPROVAL_CONTEXT_CHANGED", _issue_codes(caught.exception))

    def test_public_v1_path_enum_exposes_no_regular_or_running_write(self) -> None:
        self.assertEqual(
            tuple(NetconfWritePath),
            (NetconfWritePath.CANDIDATE_CONFIRMED,),
        )

    def test_each_common_safety_gate_blocks_before_a_plan_exists(self) -> None:
        mutations = {
            "NETCONF_TARGET_REQUIRED": {"target_device_id": "  "},
            "NETCONF_TARGET_NOT_ALLOWED": {"target_allowed": False},
            "NETCONF_LAB_OPT_IN_REQUIRED": {"lab_opt_in": False},
            "NETCONF_SCHEMA_HASH_INVALID": {"schema_hash": None},
            "NETCONF_FIXTURE_HASH_INVALID": {"fixture_hash": "BAD"},
            "NETCONF_BEFORE_HASH_INVALID": {"before_snapshot_hash": None},
            "NETCONF_SCENARIO_HASH_INVALID": {"scenario_hash": "short"},
            "NETCONF_PARAMETER_HASH_INVALID": {"parameter_hash": None},
            "NETCONF_INVENTORY_HASH_INVALID": {"inventory_hash": "BAD"},
            "NETCONF_POLICY_HASH_INVALID": {"policy_hash": None},
            "NETCONF_APPROVAL_HASH_INVALID": {"approval_binding_hash": None},
            "NETCONF_APPROVAL_CONTEXT_CHANGED": {"approval_binding_hash": _HASH_A},
            "NETCONF_APPROVAL_EXPIRY_INVALID": {"approval_expires_at": None},
            "NETCONF_APPROVAL_EXPIRED": {"approval_expires_at": _NOW - timedelta(seconds=1)},
            "NETCONF_CONFIRMED_TIMEOUT_OUT_OF_RANGE": {"confirmed_timeout_seconds": 10},
        }
        for expected_code, changes in mutations.items():
            with self.subTest(expected_code=expected_code):
                with self.assertRaises(NetconfWriteRejected) as caught:
                    build_write_plan(
                        replace(_valid_request(), **changes),
                        _valid_capabilities(),
                        now=_NOW,
                    )
                self.assertIn(expected_code, _issue_codes(caught.exception))

    def test_server_must_advertise_every_required_write_capability(self) -> None:
        capability_mutations = {
            "NETCONF_CANDIDATE_NOT_SUPPORTED": {"candidate": False},
            "NETCONF_CONFIRMED_COMMIT_NOT_SUPPORTED": {"confirmed_commit": False},
            "NETCONF_CANCEL_COMMIT_NOT_SUPPORTED": {"cancel_commit": False},
        }
        for expected_code, changes in capability_mutations.items():
            with self.subTest(expected_code=expected_code):
                capabilities = replace(_valid_capabilities(), **changes)
                with self.assertRaises(NetconfWriteRejected) as caught:
                    build_write_plan(_valid_request(), capabilities, now=_NOW)
                self.assertIn(expected_code, _issue_codes(caught.exception))

    def test_naive_clock_is_rejected(self) -> None:
        with self.assertRaises(NetconfWriteRejected) as caught:
            build_write_plan(
                _valid_request(),
                _valid_capabilities(),
                now=datetime(2026, 7, 30, 1, 0),
            )
        self.assertIn("NETCONF_CLOCK_CONTEXT_INVALID", _issue_codes(caught.exception))

    def test_approval_is_bound_to_target_fixture_policy_and_timeout(self) -> None:
        approved = _valid_request()
        mutations = (
            {"target_device_id": "device-002"},
            {"fixture_hash": "1" * 64},
            {"policy_hash": "2" * 64},
            {"confirmed_timeout_seconds": 121},
        )
        for changes in mutations:
            with self.subTest(changes=changes):
                with self.assertRaises(NetconfWriteRejected) as caught:
                    build_write_plan(
                        replace(approved, **changes),
                        _valid_capabilities(),
                        now=_NOW,
                    )
                self.assertIn(
                    "NETCONF_APPROVAL_CONTEXT_CHANGED",
                    _issue_codes(caught.exception),
                )


if __name__ == "__main__":
    unittest.main()
