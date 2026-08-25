from __future__ import annotations

import json
import hashlib
import socket
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from netverify.storage import SqliteRepository, new_uuid7
from netverify.storage.backup import NetworkShareInspection
from netverify.storage.segmented_ingest import (
    CanonicalObservationRow,
    IngestProtocol,
    canonical_row_bytes,
)
from netverify.workbench import WorkbenchRuntime, WorkbenchRuntimeConfig
from netverify.storage.workspace_policy import DRIVE_REMOTE


class WorkbenchAnalyticsTests(unittest.TestCase):
    def test_exports_closed_runtime_and_imports_after_dry_run_job(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            manifest = (
                Path(__file__).parents[1]
                / "docs"
                / "requirements"
                / "build-capability-manifest.json"
            )
            source = WorkbenchRuntime(WorkbenchRuntimeConfig(root / "source", manifest))
            client = source.client()
            project = client.request(
                "POST",
                "/v1/projects",
                payload={"name": "Portable GUI", "owner": "local", "timezone": "Asia/Seoul"},
                mutation=True,
            ).body["project"]
            source.close()
            package = root / "workspace.nvspkg"
            exported = source.export_closed_workspace(package)
            self.assertTrue(package.is_file())
            self.assertEqual(exported.manifest.repository_path, "netverify.sqlite3")

            control = WorkbenchRuntime(WorkbenchRuntimeConfig(root / "control", manifest))
            try:
                client = control.client(timeout_seconds=30)
                destination = root / "imported"
                started = client.request(
                    "POST",
                    "/v1/portability/import-preflights",
                    payload={
                        "package_path": str(package),
                        "destination_root": str(destination),
                    },
                    mutation=True,
                )
                self.assertEqual(started.status, 202, started.body)
                preflight_job = self._wait_for_portability_job(
                    client, started.body["job"]["job_id"]
                )
                self.assertEqual(preflight_job["state"], "SUCCEEDED", preflight_job)
                self.assertFalse(destination.exists())
                approval = preflight_job["result"]
                denied = client.request(
                    "POST",
                    "/v1/portability/imports",
                    payload={
                        "package_path": approval["package_path"],
                        "destination_root": approval["destination_root"],
                        "expires_at_ns": approval["expires_at_ns"],
                        "approval_binding_hash": approval["approval_binding_hash"],
                        "approval_confirmed": False,
                    },
                    mutation=True,
                )
                self.assertEqual(denied.status, 400, denied.body)
                importing = client.request(
                    "POST",
                    "/v1/portability/imports",
                    payload={
                        "package_path": approval["package_path"],
                        "destination_root": approval["destination_root"],
                        "expires_at_ns": approval["expires_at_ns"],
                        "approval_binding_hash": approval["approval_binding_hash"],
                        "approval_confirmed": True,
                    },
                    mutation=True,
                )
                self.assertEqual(importing.status, 202, importing.body)
                imported = self._wait_for_portability_job(
                    client, importing.body["job"]["job_id"]
                )
                self.assertEqual(imported["state"], "SUCCEEDED", imported)
                self.assertEqual(
                    imported["result"]["package_sha256"],
                    approval["package_sha256"],
                )
                with SqliteRepository(destination / "netverify.sqlite3") as repository:
                    self.assertEqual(repository.get_project(project["id"]).name, "Portable GUI")
            finally:
                control.close()

    @staticmethod
    def _wait_for_portability_job(client: object, job_id: str) -> dict[str, object]:
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            job = client.request("GET", f"/v1/portability/jobs/{job_id}").body["job"]
            if job["state"] in {"SUCCEEDED", "FAILED"}:
                return job
            time.sleep(0.03)
        raise AssertionError("portability job did not reach a terminal state")

    def test_runs_closed_backup_as_quiesced_background_job(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            target = root / "network-share"
            target.mkdir()
            runtime = WorkbenchRuntime(
                WorkbenchRuntimeConfig(
                    root / "runtime",
                    Path(__file__).parents[1]
                    / "docs"
                    / "requirements"
                    / "build-capability-manifest.json",
                )
            )
            try:
                client = runtime.client(timeout_seconds=30)
                project = client.request(
                    "POST",
                    "/v1/projects",
                    payload={"name": "Backup GUI", "owner": "local", "timezone": "Asia/Seoul"},
                    mutation=True,
                ).body["project"]
                device = client.request(
                    "POST",
                    f"/v1/projects/{project['id']}/devices",
                    payload={"name": "backup-source", "mgmt_host": "127.0.0.1"},
                    mutation=True,
                ).body["device"]
                timestamp = time.time_ns()
                row = CanonicalObservationRow(
                    row_id=new_uuid7(),
                    project_id=project["id"],
                    run_id=new_uuid7(),
                    device_id=device["id"],
                    listener_id=new_uuid7(),
                    worker_instance_id=new_uuid7(),
                    protocol=IngestProtocol.FLOW,
                    schema_version=2,
                    worker_generation=1,
                    received_at_ns=timestamp,
                    source_at_ns=timestamp,
                    monotonic_ns=1,
                    source_sequence=1,
                    segment_sequence=1,
                    payload={"source": "closed-backup-test"},
                )
                imported = client.request(
                    "POST",
                    "/v1/analytics/imports",
                    payload={
                        "project_id": project["id"],
                        "content": canonical_row_bytes(row).decode("utf-8"),
                    },
                    mutation=True,
                )
                self.assertEqual(imported.status, 201, imported.body)
                rejected = client.request(
                    "POST",
                    "/v1/analytics/backups",
                    payload={
                        "target_directory": str(target),
                        "quiesce_confirmed": False,
                    },
                    mutation=True,
                )
                self.assertEqual(rejected.status, 400, rejected.body)

                inspection = NetworkShareInspection(
                    path=target,
                    remote=True,
                    exists=True,
                    is_directory=True,
                    drive_type=DRIVE_REMOTE,
                )
                with patch(
                    "netverify.storage.backup.WindowsNetworkShareProbe.inspect",
                    return_value=inspection,
                ):
                    started = client.request(
                        "POST",
                        "/v1/analytics/backups",
                        payload={
                            "target_directory": str(target),
                            "quiesce_confirmed": True,
                        },
                        mutation=True,
                    )
                    self.assertEqual(started.status, 202, started.body)
                    job_id = started.body["job"]["job_id"]
                    deadline = time.monotonic() + 10
                    while time.monotonic() < deadline:
                        job = client.request(
                            "GET", f"/v1/analytics/backups/{job_id}"
                        ).body["job"]
                        if job["state"] in {"SUCCEEDED", "FAILED"}:
                            break
                        time.sleep(0.03)
                self.assertEqual(job["state"], "SUCCEEDED", job)
                result = job["result"]
                destination = Path(result["destination_path"])
                self.assertTrue(destination.is_file())
                self.assertEqual(
                    hashlib.sha256(destination.read_bytes()).hexdigest(),
                    result["archive_sha256"],
                )
                self.assertEqual(result["audit_record_count"], 1)
                queried = client.request(
                    "POST",
                    "/v1/analytics/query",
                    payload={
                        "project_id": project["id"],
                        "run_ids": [],
                        "protocols": ["FLOW"],
                        "device_ids": [],
                        "schema_versions": [],
                        "limit": 10,
                    },
                    mutation=True,
                )
                self.assertEqual(queried.status, 200, queried.body)
                self.assertEqual(len(queried.body["page"]["items"]), 1)
            finally:
                runtime.close()

    def test_syncs_real_syslog_and_flow_observations_once_across_restart(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            data_root = Path(directory) / "runtime"
            config = WorkbenchRuntimeConfig(
                data_root,
                Path(__file__).parents[1]
                / "docs"
                / "requirements"
                / "build-capability-manifest.json",
            )
            runtime = WorkbenchRuntime(config)
            project_id = ""
            try:
                client = runtime.client(timeout_seconds=30)
                project = client.request(
                    "POST",
                    "/v1/projects",
                    payload={"name": "Collected analytics", "owner": "local", "timezone": "Asia/Seoul"},
                    mutation=True,
                ).body["project"]
                project_id = project["id"]
                client.request(
                    "POST",
                    f"/v1/projects/{project_id}/devices",
                    payload={"name": "loopback-source", "mgmt_host": "127.0.0.1"},
                    mutation=True,
                )
                listener = client.request(
                    "POST",
                    "/v1/syslog/listeners/start",
                    payload={
                        "project_id": project_id,
                        "transport": "udp",
                        "port": 0,
                        "framing": "octet-counting",
                    },
                    mutation=True,
                ).body["listener"]
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                    sender.sendto(
                        b"<134>1 2026-08-07T00:00:00Z loopback-source app 1 TEST - synced",
                        ("127.0.0.1", listener["port"]),
                    )
                collector = client.request(
                    "POST",
                    "/v1/flow/collectors/start",
                    payload={
                        "project_id": project_id,
                        "protocol": "netflow-v5",
                        "port": 0,
                        "lab_opt_in": True,
                    },
                    mutation=True,
                ).body["collector"]
                client.request(
                    "POST",
                    "/v1/flow/generate",
                    payload={
                        "collector_id": collector["collector_id"],
                        "unit_count": 1,
                        "records_per_unit": 1,
                        "seed": 7,
                        "initial_sequence": 1,
                        "include_options": False,
                        "include_redefinition": False,
                        "include_reboot": False,
                        "rate_per_second": 100,
                        "lab_opt_in": True,
                    },
                    mutation=True,
                )
                deadline = time.monotonic() + 3
                while time.monotonic() < deadline:
                    syslog_items = client.request(
                        "GET", f"/v1/syslog/events?project_id={project_id}&limit=10"
                    ).body["items"]
                    flow_items = client.request(
                        "GET", f"/v1/flow/observations?project_id={project_id}&limit=10"
                    ).body["items"]
                    if syslog_items and flow_items:
                        break
                    time.sleep(0.03)
                synced = client.request(
                    "POST",
                    "/v1/analytics/sync",
                    payload={
                        "project_id": project_id,
                        "protocols": ["syslog", "flow"],
                        "max_rows": 100,
                    },
                    mutation=True,
                )
                self.assertEqual(synced.status, 200, synced.body)
                self.assertEqual(synced.body["sync"]["row_count"], 2)
                self.assertEqual(synced.body["sync"]["segment_count"], 2)
                queried = client.request(
                    "POST",
                    "/v1/analytics/query",
                    payload={
                        "project_id": project_id,
                        "run_ids": [],
                        "protocols": ["SYSLOG", "FLOW"],
                        "device_ids": [],
                        "schema_versions": [],
                        "limit": 20,
                    },
                    mutation=True,
                ).body["page"]
                self.assertEqual({item["protocol"] for item in queried["items"]}, {"SYSLOG", "FLOW"})
                client.request(
                    "POST",
                    f"/v1/syslog/listeners/{listener['listener_id']}/stop",
                    payload={},
                    mutation=True,
                )
                client.request(
                    "POST",
                    f"/v1/flow/collectors/{collector['collector_id']}/stop",
                    payload={},
                    mutation=True,
                )
            finally:
                runtime.close()

            reopened = WorkbenchRuntime(config)
            try:
                client = reopened.client()
                repeated = client.request(
                    "POST",
                    "/v1/analytics/sync",
                    payload={
                        "project_id": project_id,
                        "protocols": ["syslog", "flow"],
                        "max_rows": 100,
                    },
                    mutation=True,
                )
                self.assertEqual(repeated.status, 200, repeated.body)
                self.assertEqual(repeated.body["sync"]["row_count"], 0)
                status = client.request(
                    "GET", f"/v1/analytics/sync-status?project_id={project_id}"
                ).body["status"]
                self.assertTrue(all(item["cursor"] for item in status["sources"]))
            finally:
                reopened.close()

    def test_runtime_imports_parquet_and_pages_read_only_duckdb_results(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runtime = WorkbenchRuntime(
                WorkbenchRuntimeConfig(
                    root / "runtime",
                    Path(__file__).parents[1]
                    / "docs"
                    / "requirements"
                    / "build-capability-manifest.json",
                )
            )
            try:
                client = runtime.client()
                project = client.request(
                    "POST",
                    "/v1/projects",
                    payload={"name": "Analytics GUI", "owner": "local", "timezone": "Asia/Seoul"},
                    mutation=True,
                ).body["project"]
                device = client.request(
                    "POST",
                    f"/v1/projects/{project['id']}/devices",
                    payload={"name": "flow-source", "mgmt_host": "127.0.0.1"},
                    mutation=True,
                ).body["device"]
                run_id = new_uuid7()
                listener_id = new_uuid7()
                worker_id = new_uuid7()
                base = time.time_ns()
                rows = tuple(
                    CanonicalObservationRow(
                        row_id=new_uuid7(),
                        project_id=project["id"],
                        run_id=run_id,
                        device_id=device["id"],
                        listener_id=listener_id,
                        worker_instance_id=worker_id,
                        protocol=IngestProtocol.FLOW,
                        schema_version=2,
                        worker_generation=1,
                        received_at_ns=base + sequence,
                        source_at_ns=base - 1_000 + sequence,
                        monotonic_ns=10_000 + sequence,
                        source_sequence=sequence,
                        segment_sequence=sequence,
                        payload={"bytes": sequence * 64, "source": "workbench"},
                    )
                    for sequence in range(1, 4)
                )
                content = b"\n".join(canonical_row_bytes(row) for row in rows).decode("utf-8")
                imported = client.request(
                    "POST",
                    "/v1/analytics/imports",
                    payload={"project_id": project["id"], "content": content},
                    mutation=True,
                )
                self.assertEqual(imported.status, 201, imported.body)
                first = client.request(
                    "POST",
                    "/v1/analytics/query",
                    payload={
                        "project_id": project["id"],
                        "run_ids": [run_id],
                        "protocols": ["FLOW"],
                        "device_ids": [device["id"]],
                        "schema_versions": [2],
                        "limit": 2,
                    },
                    mutation=True,
                )
                self.assertEqual(first.status, 200, first.body)
                cursor = first.body["page"]["evidence"]["next_cursor"]
                second = client.request(
                    "POST",
                    "/v1/analytics/query",
                    payload={
                        "project_id": project["id"],
                        "run_ids": [run_id],
                        "protocols": ["FLOW"],
                        "device_ids": [device["id"]],
                        "schema_versions": [2],
                        "after_received_at_ns": cursor["received_at_ns"],
                        "after_event_id": cursor["event_id"],
                        "limit": 2,
                    },
                    mutation=True,
                )

                self.assertEqual(imported.status, 201)
                self.assertEqual(imported.body["import"]["row_count"], 3)
                self.assertEqual(imported.body["import"]["segment_count"], 1)
                self.assertEqual(first.body["page"]["evidence"]["duckdb_access_mode"], "READ_ONLY")
                self.assertEqual(len(first.body["page"]["items"]), 2)
                self.assertEqual(len(second.body["page"]["items"]), 1)
                self.assertIsNone(second.body["page"]["evidence"]["next_cursor"])
                self.assertEqual(
                    [item["event_id"] for item in first.body["page"]["items"] + second.body["page"]["items"]],
                    [row.row_id for row in rows],
                )
                self.assertEqual(len(tuple((root / "runtime" / "analytics").rglob("*.parquet"))), 1)
                self.assertEqual(tuple((root / "runtime").rglob("*.duckdb")), ())
                self.assertNotIn("payload_json", json.dumps(first.body))

                preflight = client.request(
                    "POST",
                    "/v1/analytics/retention/preflight",
                    payload={"days": 3650, "byte_quota": 1},
                    mutation=True,
                )
                self.assertEqual(preflight.status, 200, preflight.body)
                approval = preflight.body["preflight"]
                self.assertEqual(len(approval["candidates"]), 1)
                self.assertEqual(
                    len(tuple((root / "runtime" / "analytics").rglob("*.parquet"))), 1
                )
                executed = client.request(
                    "POST",
                    "/v1/analytics/retention/execute",
                    payload={
                        "days": approval["policy"]["days"],
                        "byte_quota": approval["policy"]["byte_quota"],
                        "previewed_at_ns": approval["previewed_at_ns"],
                        "expires_at_ns": approval["expires_at_ns"],
                        "preview_sha256": approval["preview_sha256"],
                        "approval_binding_hash": approval["approval_binding_hash"],
                        "approval_confirmed": True,
                    },
                    mutation=True,
                )
                self.assertEqual(executed.status, 200, executed.body)
                self.assertEqual(executed.body["execution"]["audit_record_count"], 1)
                self.assertEqual(tuple((root / "runtime" / "analytics").rglob("*.parquet")), ())
            finally:
                runtime.close()


if __name__ == "__main__":
    unittest.main()
