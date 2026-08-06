from __future__ import annotations

import hashlib
import http.client
import json
import os
import ssl
import time
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from netverify.api import (
    BootstrapTokenAuthority,
    LocalApiApplication,
    LocalApiServer,
    RepositoryApiRuntime,
    ServiceClientAuthority,
    sign_service_client_acl,
)
from netverify.domain import RunState
from netverify.engine import (
    ControlService,
    CreateProject,
    CreateRun,
    InventoryImportService,
    RepositoryProjectDeviceService,
    RepositoryRunStateService,
    TransitionRun,
)
from netverify.storage import ScenarioVersionRecord, SqliteRepository, new_uuid7


class LocalApiControlTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = TemporaryDirectory()
        self.root = Path(self.temporary_directory.name)
        self.repository = SqliteRepository(self.root / "control.sqlite3")
        self.inventory = RepositoryProjectDeviceService(self.repository)
        self.runs = RepositoryRunStateService(self.repository)
        self.imports = InventoryImportService(self.inventory, self.repository)
        self.control = ControlService(self.inventory, self.runs, self.repository)
        self.runtime = RepositoryApiRuntime(self.repository)
        self.auth = BootstrapTokenAuthority(
            token_factory=lambda: "local-api-control-token-0000000000000001"
        )
        self.credential = self.auth.issue(process_id=os.getpid())
        self.application = LocalApiApplication(
            auth=self.auth,
            inventory=self.inventory,
            runs=self.runs,
            inventory_imports=self.imports,
            control=self.control,
            runtime=self.runtime,
            cursor_secret=b"local-api-control-cursor-secret!!",
        )

    def tearDown(self) -> None:
        self.repository.close()
        self.temporary_directory.cleanup()

    def request(
        self,
        method: str,
        target: str,
        payload: object | None = None,
        *,
        sequence: int | None = None,
        if_match: int | None = None,
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        headers = {
            "Authorization": f"Bearer {self.credential.token}",
            "X-NetVerify-Process-ID": str(self.credential.process_id),
        }
        if sequence is not None:
            headers["Idempotency-Key"] = f"control-{sequence}"
            headers["X-Request-ID"] = f"control-request-{sequence}"
        if if_match is not None:
            headers["If-Match"] = f'"{if_match}"'
        body = b"" if payload is None else json.dumps(payload, sort_keys=True).encode()
        response = self.application.handle(
            method=method,
            target=target,
            headers=headers,
            body=body,
            peer_ip="127.0.0.1",
        )
        return response.status, dict(response.body), dict(response.headers)

    def test_inventory_preview_commit_and_control_lifecycle_are_replay_safe(self) -> None:
        status, project_body, _ = self.request(
            "POST",
            "/v1/projects",
            {
                "name": "control",
                "owner": "operator",
                "timezone": "UTC",
                "tags": [],
                "safety_policy": {},
                "retention": {},
            },
            sequence=1,
        )
        self.assertEqual(status, 201)
        project_id = project_body["project"]["id"]
        inventory_json = json.dumps(
            {
                "devices": [
                    {
                        "name": "dut-1",
                        "mgmt_host": "127.0.0.1",
                        "tags": ["lab"],
                        "endpoints": [
                            {
                                "protocol": "NETCONF",
                                "role": "PRIMARY",
                                "host": "127.0.0.1",
                                "port": 830,
                                "transport": "SSH",
                                "address_family": "IPv4",
                            }
                        ],
                    }
                ]
            },
            sort_keys=True,
        )
        dry_payload = {"source_format": "json", "content": inventory_json}
        dry_status, dry_body, _ = self.request(
            "POST",
            f"/v1/projects/{project_id}/inventory-imports:dry-run",
            dry_payload,
            sequence=2,
        )
        replay_status, replay_body, _ = self.request(
            "POST",
            f"/v1/projects/{project_id}/inventory-imports:dry-run",
            dry_payload,
            sequence=2,
        )
        self.assertEqual((dry_status, replay_status), (200, 200))
        self.assertEqual(dry_body, replay_body)
        preview = dry_body["inventory_import"]
        self.assertEqual(dry_body["preview"]["creates"], 1)

        stale_status, stale_body, _ = self.request(
            "POST",
            f"/v1/projects/{project_id}/inventory-imports:commit",
            {
                "import_id": preview["id"],
                "preview_hash": "0" * 64,
                "expected_project_version": 0,
            },
            sequence=3,
            if_match=0,
        )
        self.assertEqual(stale_status, 409)
        self.assertEqual(stale_body["error"]["code"], "VERSION_CONFLICT")
        self.assertEqual(self.inventory.list_devices(project_id), ())

        commit_payload = {
            "import_id": preview["id"],
            "preview_hash": preview["preview_hash"],
            "expected_project_version": 0,
        }
        commit_status, commit_body, _ = self.request(
            "POST",
            f"/v1/projects/{project_id}/inventory-imports:commit",
            commit_payload,
            sequence=4,
            if_match=0,
        )
        replay_status, replay_body, _ = self.request(
            "POST",
            f"/v1/projects/{project_id}/inventory-imports:commit",
            commit_payload,
            sequence=4,
            if_match=0,
        )
        self.assertEqual((commit_status, replay_status), (200, 200))
        self.assertEqual(commit_body, replay_body)
        self.assertEqual(commit_body["project"]["state_version"], 1)
        device_id = self.inventory.list_devices(project_id)[0].id

        csv_status, csv_body, _ = self.request(
            "POST",
            f"/v1/projects/{project_id}/inventory-imports:dry-run",
            {
                "source_format": "csv",
                "content": "name,mgmt_host,tags\ndut-2,127.0.0.2,lab;csv\n",
            },
            sequence=10,
        )
        self.assertEqual(csv_status, 200)
        self.assertEqual(csv_body["preview"]["creates"], 1)
        self.assertEqual(csv_body["inventory_import"]["base_project_version"], 1)

        session_payload = {
            "project_id": project_id,
            "device_id": device_id,
            "protocol": "NETCONF",
        }
        session_status, session_body, _ = self.request(
            "POST", "/v1/sessions", session_payload, sequence=5
        )
        replay_status, replay_body, _ = self.request(
            "POST", "/v1/sessions", session_payload, sequence=5
        )
        self.assertEqual((session_status, replay_status), (201, 201))
        self.assertEqual(session_body, replay_body)
        session = session_body["session"]
        self.assertEqual(session["state"], "READY")
        second_session_status, second_session_body, _ = self.request(
            "POST", "/v1/sessions", session_payload, sequence=12
        )
        self.assertEqual(second_session_status, 201)
        second_session = second_session_body["session"]

        listener_payload = {
            "owner_kind": "MANUAL_SESSION",
            "owner_id": session["id"],
            "protocol": "SYSLOG",
            "bind_host": "127.0.0.1",
            "port": 5514,
            "transport": "UDP",
        }
        listener_status, listener_body, _ = self.request(
            "POST", "/v1/listeners", listener_payload, sequence=6
        )
        self.assertEqual(listener_status, 201)
        listener = listener_body["listener"]
        second_listener_payload = {
            **listener_payload,
            "owner_id": second_session["id"],
            "port": 5515,
        }
        second_listener_status, second_listener_body, _ = self.request(
            "POST", "/v1/listeners", second_listener_payload, sequence=13
        )
        self.assertEqual(second_listener_status, 201)
        second_listener = second_listener_body["listener"]

        first_session_page_status, first_session_page, _ = self.request(
            "GET", "/v1/sessions?limit=1"
        )
        self.assertEqual(first_session_page_status, 200)
        second_session_page_status, second_session_page, _ = self.request(
            "GET",
            f"/v1/sessions?limit=1&cursor={first_session_page['next_cursor']}",
        )
        self.assertEqual(second_session_page_status, 200)
        self.assertEqual(
            {first_session_page["items"][0]["id"], second_session_page["items"][0]["id"]},
            {session["id"], second_session["id"]},
        )
        first_listener_page_status, first_listener_page, _ = self.request(
            "GET", "/v1/listeners?limit=1"
        )
        self.assertEqual(first_listener_page_status, 200)
        second_listener_page_status, second_listener_page, _ = self.request(
            "GET",
            f"/v1/listeners?limit=1&cursor={first_listener_page['next_cursor']}",
        )
        self.assertEqual(second_listener_page_status, 200)
        self.assertEqual(
            {first_listener_page["items"][0]["id"], second_listener_page["items"][0]["id"]},
            {listener["id"], second_listener["id"]},
        )
        start_status, start_body, _ = self.request(
            "POST",
            f"/v1/listeners/{listener['id']}:start",
            {"expected_state_version": 0},
            sequence=7,
            if_match=0,
        )
        self.assertEqual(start_status, 200)
        self.assertEqual(start_body["listener"]["state"], "READY")
        blocked_status, blocked_body, _ = self.request(
            "DELETE",
            f"/v1/sessions/{session['id']}",
            {"expected_state_version": 1},
            sequence=11,
            if_match=1,
        )
        self.assertEqual(blocked_status, 409)
        self.assertEqual(blocked_body["error"]["code"], "INVALID_STATE_TRANSITION")
        self.assertEqual(self.control.get_session(session["id"]).state, "READY")
        stop_status, stop_body, _ = self.request(
            "POST",
            f"/v1/listeners/{listener['id']}:stop",
            {"expected_state_version": 2},
            sequence=8,
            if_match=2,
        )
        self.assertEqual(stop_status, 200)
        self.assertEqual(stop_body["listener"]["state"], "STOPPED")
        close_status, close_body, _ = self.request(
            "DELETE",
            f"/v1/sessions/{session['id']}",
            {"expected_state_version": 1},
            sequence=9,
            if_match=1,
        )
        self.assertEqual(close_status, 200)
        self.assertEqual(close_body["session"]["state"], "CLOSED")

        second_start_status, second_start_body, _ = self.request(
            "POST",
            f"/v1/listeners/{second_listener['id']}:start",
            {"expected_state_version": 0},
            sequence=14,
            if_match=0,
        )
        self.assertEqual(second_start_status, 200)
        second_stop_status, second_stop_body, _ = self.request(
            "POST",
            f"/v1/listeners/{second_listener['id']}:stop",
            {"expected_state_version": second_start_body["listener"]["state_version"]},
            sequence=15,
            if_match=second_start_body["listener"]["state_version"],
        )
        self.assertEqual(second_stop_status, 200)
        self.assertEqual(second_stop_body["listener"]["state"], "STOPPED")
        second_close_status, second_close_body, _ = self.request(
            "DELETE",
            f"/v1/sessions/{second_session['id']}",
            {"expected_state_version": second_session["state_version"]},
            sequence=16,
            if_match=second_session["state_version"],
        )
        self.assertEqual(second_close_status, 200)
        self.assertEqual(second_close_body["session"]["state"], "CLOSED")

        list_status, list_body, _ = self.request("GET", "/v1/sessions?limit=1")
        self.assertEqual(list_status, 200)
        self.assertIn(list_body["items"][0]["id"], {session["id"], second_session["id"]})
        failed_audits = [
            row for row in self.application.audit_entries if row.request_id == "control-request-3"
        ]
        self.assertEqual(len(failed_audits), 1)
        self.assertEqual(failed_audits[0].error_code, "VERSION_CONFLICT")

    def test_run_approve_reject_and_cancel_enforce_binding_and_cas(self) -> None:
        project = self.inventory.create_project(
            CreateProject(name="decisions", owner="operator", timezone="UTC")
        )
        scenario_version_id = new_uuid7()
        self.repository.add_scenario_version(
            ScenarioVersionRecord(
                id=scenario_version_id,
                project_id=project.id,
                scenario_id=new_uuid7(),
                schema_version="1",
                content_yaml="schema_version: 1\n",
                sha256=hashlib.sha256(b"schema_version: 1\n").hexdigest(),
                created_by="test",
                created_at_ns=time.time_ns(),
            )
        )
        expires_at_ns = time.time_ns() + 60_000_000_000
        run = self.runs.create_run(
            CreateRun(
                project_id=project.id,
                scenario_version_id=scenario_version_id,
                seed=7,
                approval_binding_hash="a" * 64,
                approval_policy_hash="b" * 64,
                approval_expires_at_ns=expires_at_ns,
            )
        )
        preflight = self.runs.transition_run(
            TransitionRun(
                run_id=run.id,
                expected_state=RunState.QUEUED,
                expected_state_version=0,
                next_state=RunState.PREFLIGHT,
                idempotency_key="prepare-preflight",
                reason_code="PREFLIGHT_STARTED",
            )
        ).run
        awaiting = self.runs.transition_run(
            TransitionRun(
                run_id=run.id,
                expected_state=RunState.PREFLIGHT,
                expected_state_version=preflight.state_version,
                next_state=RunState.AWAITING_APPROVAL,
                idempotency_key="prepare-awaiting",
                reason_code="APPROVAL_REQUIRED",
            )
        ).run
        decision_payload = {
            "expected_state_version": awaiting.state_version,
            "binding_hash": "0" * 64,
            "policy_hash": "b" * 64,
            "expires_at_ns": expires_at_ns,
            "approver": "operator",
        }
        stale_status, stale_body, _ = self.request(
            "POST",
            f"/v1/runs/{run.id}:approve",
            decision_payload,
            sequence=20,
            if_match=awaiting.state_version,
        )
        self.assertEqual(stale_status, 409)
        self.assertEqual(stale_body["error"]["code"], "INVALID_STATE_TRANSITION")
        self.assertEqual(self.runs.get_run(run.id).state, RunState.AWAITING_APPROVAL.value)

        decision_payload["binding_hash"] = "a" * 64
        approve_status, approve_body, _ = self.request(
            "POST",
            f"/v1/runs/{run.id}:approve",
            decision_payload,
            sequence=21,
            if_match=awaiting.state_version,
        )
        replay_status, replay_body, _ = self.request(
            "POST",
            f"/v1/runs/{run.id}:approve",
            decision_payload,
            sequence=21,
            if_match=awaiting.state_version,
        )
        self.assertEqual((approve_status, replay_status), (200, 200))
        self.assertEqual(approve_body, replay_body)
        self.assertEqual(approve_body["run"]["state"], RunState.RUNNING.value)

        cancel_status, cancel_body, _ = self.request(
            "POST",
            f"/v1/runs/{run.id}:cancel",
            {"expected_state_version": approve_body["run"]["state_version"]},
            sequence=22,
            if_match=approve_body["run"]["state_version"],
        )
        cancel_replay_status, cancel_replay_body, _ = self.request(
            "POST",
            f"/v1/runs/{run.id}:cancel",
            {"expected_state_version": approve_body["run"]["state_version"]},
            sequence=22,
            if_match=approve_body["run"]["state_version"],
        )
        self.assertEqual(cancel_status, 200)
        self.assertEqual(cancel_replay_status, 200)
        self.assertEqual(cancel_body, cancel_replay_body)
        self.assertEqual(cancel_body["run"]["state"], RunState.CANCELLING.value)

        queued = self.runs.create_run(
            CreateRun(project_id=project.id, scenario_version_id=scenario_version_id, seed=8)
        )
        direct_cancel_status, direct_cancel_body, _ = self.request(
            "POST",
            f"/v1/runs/{queued.id}:cancel",
            {"expected_state_version": 0},
            sequence=23,
            if_match=0,
        )
        self.assertEqual(direct_cancel_status, 200)
        self.assertEqual(direct_cancel_body["run"]["state"], RunState.CANCELLED.value)

        rejected_run = self.runs.create_run(
            CreateRun(
                project_id=project.id,
                scenario_version_id=scenario_version_id,
                seed=9,
                approval_binding_hash="c" * 64,
                approval_policy_hash="d" * 64,
                approval_expires_at_ns=expires_at_ns,
            )
        )
        rejected_preflight = self.runs.transition_run(
            TransitionRun(
                run_id=rejected_run.id,
                expected_state=RunState.QUEUED,
                expected_state_version=0,
                next_state=RunState.PREFLIGHT,
                idempotency_key="reject-preflight",
                reason_code="PREFLIGHT_STARTED",
            )
        ).run
        rejected_awaiting = self.runs.transition_run(
            TransitionRun(
                run_id=rejected_run.id,
                expected_state=RunState.PREFLIGHT,
                expected_state_version=rejected_preflight.state_version,
                next_state=RunState.AWAITING_APPROVAL,
                idempotency_key="reject-awaiting",
                reason_code="APPROVAL_REQUIRED",
            )
        ).run
        reject_status, reject_body, _ = self.request(
            "POST",
            f"/v1/runs/{rejected_run.id}:reject",
            {
                "expected_state_version": rejected_awaiting.state_version,
                "binding_hash": "c" * 64,
                "policy_hash": "d" * 64,
                "expires_at_ns": expires_at_ns,
                "approver": "operator",
            },
            sequence=24,
            if_match=rejected_awaiting.state_version,
        )
        reject_replay_status, reject_replay_body, _ = self.request(
            "POST",
            f"/v1/runs/{rejected_run.id}:reject",
            {
                "expected_state_version": rejected_awaiting.state_version,
                "binding_hash": "c" * 64,
                "policy_hash": "d" * 64,
                "expires_at_ns": expires_at_ns,
                "approver": "operator",
            },
            sequence=24,
            if_match=rejected_awaiting.state_version,
        )
        self.assertEqual(reject_status, 200)
        self.assertEqual(reject_replay_status, 200)
        self.assertEqual(reject_body, reject_replay_body)
        self.assertEqual(reject_body["run"]["state"], RunState.ABORTED.value)


class LocalApiMutualTlsTests(unittest.TestCase):
    def test_service_certificate_and_signed_acl_gate_before_resource_lookup(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            now = datetime.now(UTC)
            ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            ca_name = _name("Local API CA")
            ca_cert = _certificate(
                subject_name=ca_name,
                subject_key=ca_key,
                issuer_name=ca_name,
                issuer_key=ca_key,
                is_ca=True,
                eku=None,
                now=now,
            )
            server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            server_cert = _certificate(
                subject_name=_name("localhost"),
                subject_key=server_key,
                issuer_name=ca_name,
                issuer_key=ca_key,
                is_ca=False,
                eku=ExtendedKeyUsageOID.SERVER_AUTH,
                now=now,
            )
            client_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            client_cert = _certificate(
                subject_name=_name("service.local"),
                subject_key=client_key,
                issuer_name=ca_name,
                issuer_key=ca_key,
                is_ca=False,
                eku=ExtendedKeyUsageOID.CLIENT_AUTH,
                now=now,
            )
            other_client_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            other_client_cert = _certificate(
                subject_name=_name("other-service.local"),
                subject_key=other_client_key,
                issuer_name=ca_name,
                issuer_key=ca_key,
                is_ca=False,
                eku=ExtendedKeyUsageOID.CLIENT_AUTH,
                now=now,
            )
            paths = {
                "ca": root / "ca.pem",
                "server_cert": root / "server.pem",
                "server_key": root / "server-key.pem",
                "client_cert": root / "client.pem",
                "client_key": root / "client-key.pem",
                "other_client_cert": root / "other-client.pem",
                "other_client_key": root / "other-client-key.pem",
            }
            paths["ca"].write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
            _write_identity(paths["server_cert"], paths["server_key"], server_cert, server_key)
            _write_identity(paths["client_cert"], paths["client_key"], client_cert, client_key)
            _write_identity(
                paths["other_client_cert"],
                paths["other_client_key"],
                other_client_cert,
                other_client_key,
            )

            repository = SqliteRepository(root / "mtls.sqlite3")
            inventory = RepositoryProjectDeviceService(repository)
            runs = RepositoryRunStateService(repository)
            bootstrap = BootstrapTokenAuthority(
                token_factory=lambda: "unused-bootstrap-token-00000000000001"
            )
            bootstrap.issue(process_id=os.getpid())
            signer = ed25519.Ed25519PrivateKey.generate()
            issued_at_ns = time.time_ns() - 1_000_000_000
            policy = sign_service_client_acl(
                actor="service:test",
                certificate_der=client_cert.public_bytes(serialization.Encoding.DER),
                client_cidrs=("127.0.0.0/8",),
                methods=("GET",),
                path_prefixes=("/v1/projects",),
                issued_at_ns=issued_at_ns,
                expires_at_ns=issued_at_ns + 60_000_000_000,
                private_key=signer,
            )
            authority = ServiceClientAuthority((policy,), signer.public_key())
            application = LocalApiApplication(
                auth=bootstrap,
                inventory=inventory,
                runs=runs,
                service_auth=authority,
            )
            server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_context.minimum_version = ssl.TLSVersion.TLSv1_2
            server_context.load_cert_chain(paths["server_cert"], paths["server_key"])
            server_context.load_verify_locations(paths["ca"])
            server_context.verify_mode = ssl.CERT_REQUIRED
            server = LocalApiServer(application, ssl_context=server_context).start()
            try:
                host, port = server.address
                client_context = ssl.create_default_context(cafile=paths["ca"])
                client_context.check_hostname = False
                client_context.load_cert_chain(paths["client_cert"], paths["client_key"])
                connection = http.client.HTTPSConnection(
                    host,
                    port,
                    context=client_context,
                    timeout=5,
                )
                connection.request("GET", "/v1/projects")
                response = connection.getresponse()
                self.assertEqual(response.status, 200)
                self.assertEqual(json.loads(response.read())["items"], [])
                connection.close()

                other_context = ssl.create_default_context(cafile=paths["ca"])
                other_context.check_hostname = False
                other_context.load_cert_chain(
                    paths["other_client_cert"],
                    paths["other_client_key"],
                )
                wrong_certificate = http.client.HTTPSConnection(
                    host,
                    port,
                    context=other_context,
                    timeout=5,
                )
                wrong_certificate.request("GET", "/v1/projects")
                wrong_response = wrong_certificate.getresponse()
                wrong_body = json.loads(wrong_response.read())
                self.assertEqual(wrong_response.status, 401)
                self.assertEqual(wrong_body["error"]["code"], "AUTHENTICATION_FAILED")
                wrong_certificate.close()

                missing_context = ssl.create_default_context(cafile=paths["ca"])
                missing_context.check_hostname = False
                missing_certificate = http.client.HTTPSConnection(
                    host,
                    port,
                    context=missing_context,
                    timeout=5,
                )
                with self.assertRaises((ssl.SSLError, ConnectionError, OSError)):
                    missing_certificate.request("GET", "/v1/projects")
                    missing_certificate.getresponse()
                missing_certificate.close()

                denied = http.client.HTTPSConnection(
                    host,
                    port,
                    context=client_context,
                    timeout=5,
                )
                denied.request("GET", "/v1/runs/secret-resource")
                denied_response = denied.getresponse()
                denied_body = json.loads(denied_response.read())
                self.assertEqual(denied_response.status, 401)
                self.assertEqual(denied_body["error"]["code"], "AUTHENTICATION_FAILED")
                self.assertNotIn("secret-resource", json.dumps(denied_body))
                denied.close()
            finally:
                server.close()
                repository.close()


def _name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _certificate(
    *,
    subject_name: x509.Name,
    subject_key,
    issuer_name: x509.Name,
    issuer_key,
    is_ca: bool,
    eku,
    now: datetime,
) -> x509.Certificate:
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject_name)
        .issuer_name(issuer_name)
        .public_key(subject_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
    )
    if eku is not None:
        builder = builder.add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
    return builder.sign(issuer_key, hashes.SHA256())


def _write_identity(cert_path: Path, key_path: Path, certificate, private_key) -> None:
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
