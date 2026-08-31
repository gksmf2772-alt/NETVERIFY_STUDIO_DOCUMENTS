from __future__ import annotations

import hashlib
import http.client
import json
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from netverify.api import (
    BootstrapTokenAuthority,
    LocalApiApplication,
    LocalApiServer,
    RepositoryApiRuntime,
)
from netverify.domain import RunState, StepState
from netverify.engine import (
    CreateRun,
    CreateStepRun,
    RepositoryProjectDeviceService,
    RepositoryRunStateService,
    TransitionRun,
    TransitionStep,
)
from netverify.evidence import (
    CommitRunEvidence,
    RepositoryEvidenceService,
    SaveScenarioVersion,
)
from netverify.storage import SqliteRepository, new_uuid7

_ROOT = Path(__file__).parents[1]
_PROFILE_PATH = Path(__file__).parent / "cases" / "local-api-profile.json"


class _IdSequence:
    def __init__(self, *, start: int) -> None:
        self._next = start

    def __call__(self) -> str:
        sequence = self._next
        self._next += 1
        return new_uuid7(
            unix_ms=1_720_400_000_000 + sequence,
            random_bits=sequence,
        )


class _Clock:
    def __init__(self) -> None:
        self.now_ns = 1_720_400_000_000_000_000

    def __call__(self) -> int:
        return self.now_ns


class LocalApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary_directory = TemporaryDirectory()
        database_path = Path(self._temporary_directory.name) / "local-api.sqlite3"
        self.repository = SqliteRepository(database_path)
        self.inventory = RepositoryProjectDeviceService(
            self.repository,
            id_factory=_IdSequence(start=1),
        )
        self.runs = RepositoryRunStateService(
            self.repository,
            id_factory=_IdSequence(start=100),
            clock_ns=lambda: 1_720_400_000_000_000_000,
        )
        self.evidence = RepositoryEvidenceService(
            self.repository,
            self.repository,
            id_factory=_IdSequence(start=200),
            clock_ns=lambda: 1_720_400_000_000_000_000,
        )
        self.runtime = RepositoryApiRuntime(
            self.repository,
            id_factory=_IdSequence(start=300),
            clock_ns=lambda: 1_720_400_000_000_000_000,
        )
        self.clock = _Clock()
        self.auth = BootstrapTokenAuthority(
            clock_ns=self.clock,
            token_factory=lambda: "fixture-bootstrap-token-0000000000000001",
        )
        self.credential = self.auth.issue(process_id=os.getpid(), ttl_seconds=60)
        self.application = LocalApiApplication(
            auth=self.auth,
            inventory=self.inventory,
            runs=self.runs,
            evidence=self.evidence,
            runtime=self.runtime,
            cursor_secret=b"local-api-cursor-secret-32-bytes!!",
            clock_ns=self.clock,
        )
        self.server = LocalApiServer(self.application).start()

    def tearDown(self) -> None:
        self.server.close()
        self.repository.close()
        self._temporary_directory.cleanup()

    def _request(
        self,
        method: str,
        target: str,
        *,
        payload: object | None = None,
        headers: dict[str, str] | None = None,
        authenticated: bool = True,
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        request_headers = dict(headers or {})
        if authenticated:
            request_headers.update(
                {
                    "Authorization": f"Bearer {self.credential.token}",
                    "X-NetVerify-Process-ID": str(self.credential.process_id),
                }
            )
        body = None
        if payload is not None:
            body = json.dumps(
                payload,
                ensure_ascii=False,
                allow_nan=False,
                sort_keys=True,
                separators=(",", ":"),
            ).encode()
            request_headers["Content-Type"] = "application/json"
        host, port = self.server.address
        connection = http.client.HTTPConnection(host, port, timeout=5)
        try:
            connection.request(method, target, body=body, headers=request_headers)
            response = connection.getresponse()
            response_body = json.loads(response.read())
            return response.status, response_body, dict(response.getheaders())
        finally:
            connection.close()

    @staticmethod
    def _mutation_headers(
        sequence: int,
        *,
        if_match: int | None = None,
    ) -> dict[str, str]:
        headers = {
            "Idempotency-Key": f"idem-{sequence}",
            "X-Request-ID": f"request-{sequence}",
        }
        if if_match is not None:
            headers["If-Match"] = f'"{if_match}"'
        return headers

    def _create_project(
        self,
        sequence: int,
        *,
        name: str = "Local verification",
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        return self._request(
            "POST",
            "/v1/projects",
            payload={
                "name": name,
                "owner": "operator",
                "retention": {"days": 7},
                "safety_policy": {"netconf_write": True},
                "tags": ["local", "test"],
                "timezone": "Asia/Seoul",
            },
            headers=self._mutation_headers(sequence),
        )

    def test_bind_and_bootstrap_auth_fail_closed_without_resource_disclosure(self) -> None:
        with self.assertRaisesRegex(ValueError, "loopback"):
            LocalApiServer(self.application, host="0.0.0.0")

        missing_status, missing_body, _ = self._request(
            "GET",
            "/v1/projects",
            authenticated=False,
        )
        unknown_status, unknown_body, _ = self._request(
            "GET",
            "/v1/projects/does-not-exist",
            authenticated=False,
        )
        wrong_process_status, wrong_process_body, _ = self._request(
            "GET",
            "/v1/projects",
            headers={
                "Authorization": f"Bearer {self.credential.token}",
                "X-NetVerify-Process-ID": str(self.credential.process_id + 1),
            },
            authenticated=False,
        )

        self.assertEqual(missing_status, 401)
        self.assertEqual(unknown_status, 401)
        self.assertEqual(wrong_process_status, 401)
        self.assertEqual(missing_body, unknown_body)
        self.assertEqual(missing_body, wrong_process_body)
        self.assertEqual(self.inventory.list_projects(), ())
        serialized = json.dumps(missing_body)
        self.assertNotIn(self.credential.token, serialized)
        self.assertNotIn("traceback", serialized.lower())

        self.clock.now_ns = self.credential.expires_at_ns
        expired_status, expired_body, _ = self._request("GET", "/v1/projects")
        self.assertEqual(expired_status, 401)
        self.assertEqual(expired_body, missing_body)

    def test_project_device_endpoint_routes_are_idempotent_and_cursor_bounded(self) -> None:
        first_status, first_body, _ = self._create_project(1, name="first")
        replay_status, replay_body, _ = self._create_project(1, name="first")
        conflict_status, conflict_body, _ = self._create_project(1, name="changed")
        second_status, second_body, _ = self._create_project(2, name="second")

        self.assertEqual(first_status, 201)
        self.assertEqual(replay_status, 201)
        self.assertEqual(first_body, replay_body)
        self.assertEqual(conflict_status, 409)
        self.assertEqual(
            conflict_body["error"]["code"],
            "IDEMPOTENCY_KEY_REUSED",
        )
        self.assertEqual(second_status, 201)
        first_id = first_body["project"]["id"]
        second_id = second_body["project"]["id"]

        page_status, page_body, _ = self._request("GET", "/v1/projects?limit=1")
        self.assertEqual(page_status, 200)
        self.assertEqual([item["id"] for item in page_body["items"]], [first_id])
        self.assertNotEqual(page_body["next_cursor"], first_id)
        next_status, next_body, _ = self._request(
            "GET",
            f"/v1/projects?limit=1&cursor={page_body['next_cursor']}",
        )
        self.assertEqual(next_status, 200)
        self.assertEqual([item["id"] for item in next_body["items"]], [second_id])
        invalid_limit, invalid_limit_body, _ = self._request("GET", "/v1/projects?limit=201")
        self.assertEqual(invalid_limit, 400)
        self.assertEqual(invalid_limit_body["error"]["code"], "PAGE_LIMIT_INVALID")

        device_status, device_body, _ = self._request(
            "POST",
            f"/v1/projects/{first_id}/devices",
            payload={
                "cli_mode": "netconf",
                "mgmt_host": "router-01.local",
                "name": "router-01",
                "resolved_ip": "192.0.2.10",
                "tags": ["lab"],
                "vendor": "fixture",
            },
            headers=self._mutation_headers(3),
        )
        self.assertEqual(device_status, 201)
        device_id = device_body["device"]["id"]
        endpoint_status, endpoint_body, _ = self._request(
            "POST",
            f"/v1/devices/{device_id}/endpoints",
            payload={
                "address_family": "dns",
                "credential_ref_id": "credential://local/router-01",
                "host": "router-01.local",
                "port": 830,
                "protocol": "netconf",
                "role": "management",
                "timeout_ms": 5000,
                "transport": "ssh",
                "trust_policy": {"mode": "pin"},
            },
            headers=self._mutation_headers(4),
        )
        self.assertEqual(endpoint_status, 201)

        inventory_status, inventory_body, _ = self._request(
            "GET",
            f"/v1/projects/{first_id}/inventory",
        )
        self.assertEqual(inventory_status, 200)
        self.assertEqual(inventory_body["devices"][0]["id"], device_id)
        self.assertEqual(
            inventory_body["devices"][0]["endpoints"][0]["id"],
            endpoint_body["endpoint"]["id"],
        )

        wrong_scope_status, wrong_scope_body, _ = self._request(
            "GET",
            f"/v1/projects/{first_id}/devices?cursor={page_body['next_cursor']}",
        )
        self.assertEqual(wrong_scope_status, 400)
        self.assertEqual(wrong_scope_body["error"]["code"], "CURSOR_INVALID")

        delete_status, delete_body, _ = self._request(
            "DELETE",
            f"/v1/devices/{device_id}",
            headers=self._mutation_headers(5),
        )
        self.assertEqual(delete_status, 200)
        self.assertTrue(delete_body["deleted"])
        self.assertEqual(delete_body["device"]["id"], device_id)
        missing_status, missing_body, _ = self._request("GET", f"/v1/devices/{device_id}")
        self.assertEqual(missing_status, 404)
        self.assertEqual(missing_body["error"]["code"], "DEVICE_NOT_FOUND")

    def test_run_and_step_routes_apply_cas_and_return_exact_replays(self) -> None:
        _, project_body, _ = self._create_project(10)
        project_id = project_body["project"]["id"]
        scenario_version_id = new_uuid7(
            unix_ms=1_720_400_100_000,
            random_bits=500,
        )
        run_status, run_body, run_headers = self._request(
            "POST",
            f"/v1/projects/{project_id}/runs",
            payload={"scenario_version_id": scenario_version_id, "seed": 42},
            headers=self._mutation_headers(11),
        )
        self.assertEqual(run_status, 201)
        self.assertEqual(run_headers["ETag"], '"0"')
        run_id = run_body["run"]["id"]

        step_status, step_body, step_headers = self._request(
            "POST",
            f"/v1/runs/{run_id}/steps",
            payload={"action": "netconf.get", "step_key": "read-running"},
            headers=self._mutation_headers(12),
        )
        self.assertEqual(step_status, 201)
        self.assertEqual(step_headers["ETag"], '"0"')
        step_id = step_body["step"]["id"]

        transition_payload = {
            "expected_state": "QUEUED",
            "expected_state_version": 0,
            "next_state": "PREFLIGHT",
            "reason_code": "PREFLIGHT_STARTED",
        }
        transition_headers = self._mutation_headers(13, if_match=0)
        first_status, first_body, first_headers = self._request(
            "POST",
            f"/v1/runs/{run_id}/transitions",
            payload=transition_payload,
            headers=transition_headers,
        )
        _replay_status, replay_body, replay_headers = self._request(
            "POST",
            f"/v1/runs/{run_id}/transitions",
            payload=transition_payload,
            headers=transition_headers,
        )
        self.assertEqual(first_status, 200)
        self.assertEqual(first_body, replay_body)
        self.assertEqual(first_headers["ETag"], replay_headers["ETag"])
        self.assertEqual(first_body["run"]["state_version"], 1)

        stale_status, stale_body, _ = self._request(
            "POST",
            f"/v1/runs/{run_id}/transitions",
            payload=transition_payload,
            headers=self._mutation_headers(14, if_match=0),
        )
        self.assertEqual(stale_status, 409)
        self.assertEqual(stale_body["error"]["code"], "VERSION_CONFLICT")
        self.assertEqual(stale_body["request_id"], "request-14")
        self.assertEqual(self.runs.get_run(run_id).state_version, 1)
        stale_audit = self.application.audit_entries[-1]
        self.assertEqual(stale_audit.request_id, "request-14")
        self.assertEqual(stale_audit.error_code, "VERSION_CONFLICT")
        self.assertEqual(stale_audit.outcome, "FAILED")

        step_transition_status, step_transition_body, step_transition_headers = self._request(
            "POST",
            f"/v1/steps/{step_id}/transitions",
            payload={
                "expected_state": "PENDING",
                "expected_state_version": 0,
                "next_state": "READY",
                "reason_code": "DEPENDENCIES_READY",
            },
            headers=self._mutation_headers(15, if_match=0),
        )
        self.assertEqual(step_transition_status, 200)
        self.assertEqual(step_transition_body["step"]["state"], "READY")
        self.assertEqual(step_transition_headers["ETag"], '"1"')

    def test_mutations_require_request_and_idempotency_keys_with_safe_errors(self) -> None:
        missing_request_status, missing_request_body, _ = self._request(
            "POST",
            "/v1/projects",
            payload={
                "name": "blocked",
                "owner": "operator",
                "timezone": "UTC",
            },
            headers={"Idempotency-Key": "present"},
        )
        self.assertEqual(missing_request_status, 400)
        self.assertEqual(missing_request_body["error"]["code"], "REQUEST_ID_REQUIRED")

        missing_idempotency_status, missing_idempotency_body, _ = self._request(
            "POST",
            "/v1/projects",
            payload={
                "name": "blocked",
                "owner": "operator",
                "timezone": "UTC",
            },
            headers={"X-Request-ID": "request-missing-idempotency"},
        )
        self.assertEqual(missing_idempotency_status, 400)
        self.assertEqual(
            missing_idempotency_body["error"]["code"],
            "IDEMPOTENCY_KEY_REQUIRED",
        )
        self.assertEqual(self.inventory.list_projects(), ())
        serialized = json.dumps(missing_idempotency_body)
        self.assertNotIn("traceback", serialized.lower())
        self.assertNotIn(self.credential.token, serialized)

    def test_command_replay_and_audit_survive_application_restart(self) -> None:
        first_status, first_body, _ = self._create_project(18)
        first_id = first_body["project"]["id"]
        self.server.close()

        self.runtime = RepositoryApiRuntime(
            self.repository,
            id_factory=_IdSequence(start=600),
            clock_ns=lambda: 1_720_400_000_000_000_100,
        )
        self.application = LocalApiApplication(
            auth=self.auth,
            inventory=self.inventory,
            runs=self.runs,
            evidence=self.evidence,
            runtime=self.runtime,
            cursor_secret=b"local-api-cursor-secret-32-bytes!!",
            clock_ns=self.clock,
        )
        self.server = LocalApiServer(self.application).start()
        replay_status, replay_body, _ = self._create_project(18)
        conflict_status, conflict_body, _ = self._create_project(
            18,
            name="Different command",
        )
        audit_status, audit_body, _ = self._request("GET", "/v1/audit?limit=10")
        event_status, event_body, _ = self._request("GET", "/v1/events?limit=10")

        self.assertEqual(
            (
                first_status,
                replay_status,
                conflict_status,
                audit_status,
                event_status,
            ),
            (201, 201, 409, 200, 200),
        )
        self.assertEqual(replay_body["project"]["id"], first_id)
        self.assertEqual(conflict_body["error"]["code"], "IDEMPOTENCY_KEY_REUSED")
        self.assertEqual(len(self.inventory.list_projects()), 1)
        self.assertEqual(
            [item["outcome"] for item in audit_body["items"]],
            ["SUCCEEDED", "REPLAYED", "FAILED"],
        )
        self.assertTrue(all(item["entry_hash"] for item in audit_body["items"]))
        self.assertEqual(
            [item["payload"]["outcome"] for item in event_body["items"]],
            ["SUCCEEDED", "REPLAYED", "FAILED"],
        )

    def test_ambiguous_in_progress_command_blocks_duplicate_mutation(self) -> None:
        payload = {
            "name": "Ambiguous project",
            "owner": "operator",
            "timezone": "UTC",
        }
        command_hash = hashlib.sha256(
            json.dumps(
                {
                    "body": payload,
                    "if_match": None,
                    "method": "POST",
                    "path": "/v1/projects",
                },
                ensure_ascii=False,
                allow_nan=False,
                sort_keys=True,
                separators=(",", ":"),
            ).encode()
        ).hexdigest()
        self.runtime.reserve_command(
            idempotency_key="idem-19",
            command_hash=command_hash,
        )

        status, body, _ = self._request(
            "POST",
            "/v1/projects",
            payload=payload,
            headers=self._mutation_headers(19),
        )

        self.assertEqual(status, 409)
        self.assertEqual(body["error"]["code"], "COMMAND_IN_PROGRESS")
        self.assertTrue(body["error"]["retryable"])
        self.assertEqual(self.inventory.list_projects(), ())

    def test_evidence_manifest_matches_run_and_step_api_snapshots(self) -> None:
        _, project_body, _ = self._create_project(20)
        project_id = project_body["project"]["id"]
        scenario = self.evidence.save_scenario_version(
            SaveScenarioVersion(
                project_id=project_id,
                scenario_id=new_uuid7(
                    unix_ms=1_720_400_200_000,
                    random_bits=600,
                ),
                schema_version="1.0",
                canonical_yaml='schema_version: "1.0"\nid: api-evidence\n',
                created_by="operator",
            )
        )
        run = self.runs.create_run(
            CreateRun(
                project_id=project_id,
                scenario_version_id=scenario.id,
                seed=123,
            )
        )
        step = self.runs.create_step(
            CreateStepRun(
                run_id=run.id,
                step_key="assert-api",
                action="assert.equals",
            )
        )
        for expected_state, expected_version, next_state, key, reason in (
            (
                StepState.PENDING,
                0,
                StepState.READY,
                "api-step-ready",
                "DEPENDENCIES_READY",
            ),
            (
                StepState.READY,
                1,
                StepState.RUNNING,
                "api-step-running",
                "ACTION_STARTED",
            ),
            (
                StepState.RUNNING,
                2,
                StepState.PASSED,
                "api-step-passed",
                "ASSERTION_MATCHED",
            ),
        ):
            step = self.runs.transition_step(
                TransitionStep(
                    step_id=step.id,
                    expected_state=expected_state,
                    expected_state_version=expected_version,
                    next_state=next_state,
                    idempotency_key=key,
                    reason_code=reason,
                )
            ).step
        for expected_state, expected_version, next_state, key, reason in (
            (
                RunState.QUEUED,
                0,
                RunState.PREFLIGHT,
                "api-run-preflight",
                "DEQUEUED",
            ),
            (
                RunState.PREFLIGHT,
                1,
                RunState.RUNNING,
                "api-run-running",
                "PREFLIGHT_PASSED",
            ),
            (
                RunState.RUNNING,
                2,
                RunState.PASSED,
                "api-run-passed",
                "ASSERTIONS_PASSED",
            ),
        ):
            run = self.runs.transition_run(
                TransitionRun(
                    run_id=run.id,
                    expected_state=expected_state,
                    expected_state_version=expected_version,
                    next_state=next_state,
                    idempotency_key=key,
                    reason_code=reason,
                    cleanup_status="SUCCEEDED" if next_state is RunState.PASSED else None,
                )
            ).run
        committed = self.evidence.commit_run_evidence(
            CommitRunEvidence(
                run_id=run.id,
                test_case_id="CASE-EVIDENCE-API-COMPARE",
                parameter_hash=hashlib.sha256(b'{"seed":123}').hexdigest(),
                inventory_snapshot={"project_id": project_id},
                actor="operator",
                idempotency_key="api-manifest-commit",
            )
        )

        manifest_status, manifest_body, _ = self._request(
            "GET",
            f"/v1/runs/{run.id}/manifest",
        )
        verification_status, verification_body, _ = self._request(
            "GET",
            f"/v1/runs/{run.id}/evidence-verification",
        )
        run_status, run_body, _ = self._request("GET", f"/v1/runs/{run.id}")
        steps_status, steps_body, _ = self._request(
            "GET",
            f"/v1/runs/{run.id}/steps",
        )

        self.assertEqual(
            (manifest_status, verification_status, run_status, steps_status),
            (200, 200, 200, 200),
        )
        self.assertEqual(
            manifest_body["manifest"]["manifest_sha256"],
            committed.manifest.manifest_sha256,
        )
        self.assertEqual(
            manifest_body["manifest"]["manifest"]["run"],
            run_body["run"],
        )
        self.assertEqual(
            manifest_body["manifest"]["manifest"]["steps"],
            steps_body["items"],
        )
        self.assertTrue(verification_body["verification"]["valid"])
        self.assertEqual(verification_body["verification"]["issues"], [])

    def test_profile_binds_local_api_source_and_tests(self) -> None:
        profile = json.loads(_PROFILE_PATH.read_text(encoding="utf-8"))
        bindings = {binding["path"]: binding["sha256"] for binding in profile["source_bindings"]}
        for path in (
            "src/netverify/api/auth.py",
            "src/netverify/api/service_auth.py",
            "src/netverify/api/app.py",
            "src/netverify/api/server.py",
            "src/netverify/api/runtime.py",
            "src/netverify/api/__init__.py",
            "src/netverify/engine/inventory_import_service.py",
            "src/netverify/engine/control_service.py",
            "tests/test_local_api.py",
            "tests/test_local_api_control.py",
            "tests/test_api_runtime.py",
            "tests/test_api_websocket.py",
        ):
            self.assertEqual(
                bindings[path],
                hashlib.sha256((_ROOT / path).read_bytes()).hexdigest(),
            )

    def test_durable_runtime_requires_stable_cursor_secret(self) -> None:
        with self.assertRaisesRegex(ValueError, "cursor_secret"):
            LocalApiApplication(
                auth=self.auth,
                inventory=self.inventory,
                runs=self.runs,
                evidence=self.evidence,
                runtime=self.runtime,
            )


if __name__ == "__main__":
    unittest.main()
