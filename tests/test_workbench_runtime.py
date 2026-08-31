from __future__ import annotations

import asyncio
import hashlib
import json
import secrets
import socket
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from netverify.device_cli import (
    CliMockCommandRule,
    CliMockCredential,
    CliMockProcessController,
    CliMockProtocol,
    CliMockScenario,
)
from netverify.evidence import verify_evidence_bundle
from netverify.flow import FlowFixturePlan, FlowGenerator, FlowWireProtocol
from netverify.security import SecretValue
from netverify.snmp import (
    SnmpMockAgent,
    SnmpPduType,
    SnmpV3MockAgent,
    SnmpVarBind,
    SqliteUsmSaltStore,
    UsmCredentials,
    UsmEngineState,
    decode_message,
    encode_message,
    integer_value,
    parse_oid,
)
from netverify.workbench import CliWorkbenchService, WorkbenchRuntime, WorkbenchRuntimeConfig
from tests.test_flow_pcap_replay import ethernet_ipv4_udp, pcapng


async def _read_tcp_ber_message(reader: asyncio.StreamReader) -> bytes:
    prefix = await reader.readexactly(2)
    if prefix[1] < 0x80:
        length_bytes = b""
        content_length = prefix[1]
    else:
        length_count = prefix[1] & 0x7F
        length_bytes = await reader.readexactly(length_count)
        content_length = int.from_bytes(length_bytes, "big")
    return prefix + length_bytes + await reader.readexactly(content_length)


class _TcpV3ResponseTransport:
    def __init__(self, response: asyncio.Future[bytes]) -> None:
        self._response = response

    def sendto(self, payload: bytes, _address: object = None) -> None:
        if not self._response.done():
            self._response.set_result(payload)


class WorkbenchRuntimeTests(unittest.TestCase):
    def test_flow_pcapng_gui_api_analyzes_and_pages_all_results_offline(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            generated = FlowGenerator().generate(
                FlowFixturePlan(
                    protocol=FlowWireProtocol.NETFLOW_V5,
                    seed=55,
                    data_record_counts=(1, 2),
                    initial_sequence=100,
                )
            )
            capture = pcapng(
                [
                    ethernet_ipv4_udp(
                        unit.raw, source_port=9_999, destination_port=2_055
                    )
                    for unit in generated.units
                ]
            )
            capture_path = root / "flow-v5.pcapng"
            capture_path.write_bytes(capture)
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
                    payload={
                        "name": "PCAPNG GUI Lab",
                        "owner": "local",
                        "timezone": "Asia/Seoul",
                    },
                    mutation=True,
                ).body["project"]
                analyzed = client.request(
                    "POST",
                    "/v1/flow/pcap-analyses",
                    payload={
                        "project_id": project["id"],
                        "file_path": str(capture_path),
                    },
                    mutation=True,
                )
                receipt = analyzed.body["receipt"]
                summary = receipt["result"]
                analysis_id = summary["analysis_id"]
                packet_page = client.request(
                    "GET",
                    f"/v1/flow/pcap-analyses/{analysis_id}/packets?offset=0&limit=1",
                ).body["page"]
                record_page = client.request(
                    "GET",
                    f"/v1/flow/pcap-analyses/{analysis_id}/records?offset=0&limit=2",
                ).body["page"]
                final_record_page = client.request(
                    "GET",
                    f"/v1/flow/pcap-analyses/{analysis_id}/records?offset=2&limit=2",
                ).body["page"]
                evidence = client.request(
                    "GET", f"/v1/flow/receipts/{receipt['receipt_id']}/evidence"
                )

                self.assertEqual(analyzed.status, 200, str(analyzed.body))
                self.assertEqual(receipt["status"], "PASSED")
                self.assertEqual(summary["transmitted_packet_count"], 0)
                self.assertEqual(summary["packet_count"], 2)
                self.assertEqual(summary["normalized_record_count"], 3)
                self.assertEqual(summary["protocol_record_counts"], {"NETFLOW_V5": 3})
                self.assertEqual(packet_page["total"], 2)
                self.assertTrue(packet_page["has_next"])
                self.assertEqual(packet_page["items"][0]["disposition"], "FLOW_DECODED")
                self.assertEqual(record_page["total"], 3)
                self.assertTrue(record_page["has_next"])
                self.assertEqual(len(record_page["items"]), 2)
                self.assertEqual(len(final_record_page["items"]), 1)
                self.assertFalse(final_record_page["has_next"])
                self.assertEqual(evidence.status, 200, str(evidence.body))
                self.assertEqual(
                    evidence.body["evidence"]["result"]["result_key"],
                    summary["result_key"],
                )
            finally:
                runtime.close()

    def test_snmp_notification_gui_api_runs_inform_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            runtime = WorkbenchRuntime(
                WorkbenchRuntimeConfig(
                    Path(directory),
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
                    payload={
                        "name": "SNMP Notification GUI Lab",
                        "owner": "local",
                        "timezone": "Asia/Seoul",
                    },
                    mutation=True,
                ).body["project"]
                credential = client.request(
                    "POST",
                    "/v1/credentials",
                    payload={
                        "kind": "SNMP_COMMUNITY",
                        "label": "Notification Lab",
                        "community": "notification-lab-community",
                    },
                    mutation=True,
                ).body["credential"]
                device = client.request(
                    "POST",
                    f"/v1/projects/{project['id']}/devices",
                    payload={"name": "local-notification-agent", "mgmt_host": "127.0.0.1"},
                    mutation=True,
                ).body["device"]
                endpoint_response = client.request(
                    "POST",
                    f"/v1/devices/{device['id']}/endpoints",
                    payload={
                        "protocol": "snmp",
                        "role": "management",
                        "host": "127.0.0.1",
                        "port": 161,
                        "transport": "udp",
                        "address_family": "ipv4",
                        "timeout_ms": 1000,
                        "trust_policy": {"version": "v2c", "scope": "loopback-lab"},
                        "credential_ref_id": credential["credential_id"],
                    },
                    mutation=True,
                )
                endpoint = endpoint_response.body["endpoint"]
                started = client.request(
                    "POST",
                    "/v1/snmp/notification-receivers/start",
                    payload={
                        "endpoint_id": endpoint["id"],
                        "port": 0,
                        "lease_seconds": 60,
                        "lab_opt_in": True,
                    },
                    mutation=True,
                )
                receiver = started.body["receiver"]
                sent = client.request(
                    "POST",
                    "/v1/snmp/notifications/send",
                    payload={
                        "endpoint_id": endpoint["id"],
                        "receiver_id": receiver["receiver_id"],
                        "version": "v2c",
                        "kind": "inform",
                        "notification_oid": "1.3.6.1.4.1.55555.0.1",
                        "varbind_oid": "1.3.6.1.4.1.55555.1.0",
                        "varbind_type": "INTEGER",
                        "varbind_value": "7",
                        "count": 1,
                        "rate_per_second": 10,
                        "retry_count": 1,
                        "timeout_seconds": 1,
                        "seed": 73,
                        "lab_opt_in": True,
                    },
                    mutation=True,
                )
                events = client.request(
                    "GET", f"/v1/snmp/notifications?project_id={project['id']}&limit=100"
                )
                stopped = client.request(
                    "POST",
                    f"/v1/snmp/notification-receivers/{receiver['receiver_id']}/stop",
                    payload={},
                    mutation=True,
                )

                self.assertEqual(started.status, 201, str(started.body))
                self.assertGreater(receiver["port"], 0)
                self.assertEqual(sent.status, 200, str(sent.body))
                receipt = sent.body["receipt"]
                self.assertEqual(receipt["status"], "PASSED", str(receipt))
                result = receipt["protocol_evidence"]["notification_results"][0]
                self.assertTrue(result["acknowledged"])
                self.assertFalse(result["timed_out"])
                operations = [item["operation"] for item in events.body["items"]]
                self.assertIn("notification_receive", operations)
                self.assertIn("notification_send", operations)
                self.assertEqual(stopped.body["receiver"]["state"], "STOPPED")
            finally:
                runtime.close()

    def test_scenario_api_starts_monitors_and_cooperatively_cancels(self) -> None:
        source = """schema_version: "1.0"
id: cancellable-gui-run
name: Cancellable GUI run
run_timeout: 10s
safety:
  classes: [READ_ONLY]
setup: []
steps:
  - id: hold
    action: wait.delay
    with:
      milliseconds: 1500
  - id: never-started
    action: core.pass
assertions: []
cleanup:
  - id: cleanup
    action: core.pass
"""
        with tempfile.TemporaryDirectory() as directory:
            runtime = WorkbenchRuntime(
                WorkbenchRuntimeConfig(
                    Path(directory),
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
                    payload={
                        "name": "Scenario Cancel Lab",
                        "owner": "local",
                        "timezone": "Asia/Seoul",
                    },
                    mutation=True,
                ).body["project"]
                preflight = client.request(
                    "POST",
                    "/v1/scenarios:preflight",
                    payload={
                        "project_id": project["id"],
                        "scenario": source,
                        "parameters": {},
                        "actor": "operator",
                        "seed": 73,
                    },
                    mutation=True,
                ).body["preflight"]
                started = client.request(
                    "POST",
                    f"/v1/scenario-preflights/{preflight['preflight_id']}:start",
                    payload={"actor": "operator", "seed": 73},
                    mutation=True,
                )
                run = started.body["execution"]["run"]
                premature_export = client.request(
                    "POST",
                    "/v1/exports",
                    payload={"format": "bundle", "run_id": run["id"]},
                    mutation=True,
                )
                cancelled = client.request(
                    "POST",
                    f"/v1/runs/{run['id']}:cancel",
                    payload={
                        "expected_state_version": run["state_version"],
                        "reason_code": "GUI_CANCEL_REQUESTED",
                    },
                    if_match=run["state_version"],
                    mutation=True,
                )

                self.assertEqual(started.status, 202, str(started.body))
                self.assertEqual(run["state"], "RUNNING")
                self.assertEqual(premature_export.status, 409)
                self.assertEqual(
                    premature_export.body["error"]["code"],
                    "EVIDENCE_RUN_NOT_TERMINAL",
                )
                self.assertEqual(cancelled.status, 200, str(cancelled.body))
                self.assertEqual(cancelled.body["run"]["state"], "CANCELLING")

                deadline = time.monotonic() + 4
                final = run
                while time.monotonic() < deadline:
                    final = client.request("GET", f"/v1/runs/{run['id']}").body["run"]
                    if final["state"] == "CANCELLED":
                        break
                    time.sleep(0.05)
                steps = client.request(
                    "GET", f"/v1/runs/{run['id']}/steps?limit=200"
                ).body["items"]

                self.assertEqual(final["state"], "CANCELLED", str(final))
                self.assertEqual(final["cleanup_status"], "SUCCEEDED")
                self.assertEqual(
                    {item["step_key"]: item["state"] for item in steps},
                    {
                        "hold": "PASSED",
                        "never-started": "CANCELLED",
                        "cleanup": "PASSED",
                    },
                )
                self.assertEqual(
                    client.request("GET", f"/v1/runs/{run['id']}/manifest").status,
                    200,
                )
            finally:
                runtime.close()

    def test_scenario_api_runs_flow_resource_generate_and_cleanup_actions(self) -> None:
        source = """schema_version: "1.0"
id: scenario-flow-loopback
name: Scenario Flow loopback
run_timeout: 20s
safety:
  classes: [EXTERNAL_LISTENER, TEST_TRAFFIC]
setup:
  - id: collector
    action: flow.collector.start
    with:
      protocol: netflow-v5
      port: 0
steps:
  - id: generate
    action: flow.generate
    target: "${steps.collector.collector_id}"
    with:
      unit_count: 1
      records_per_unit: 1
      rate_per_second: 10.0
assertions: []
cleanup:
  - id: stop
    action: flow.collector.stop
    target: "${steps.collector.collector_id}"
"""
        with tempfile.TemporaryDirectory() as directory:
            runtime = WorkbenchRuntime(
                WorkbenchRuntimeConfig(
                    Path(directory),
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
                    payload={
                        "name": "Scenario Flow Lab",
                        "owner": "local",
                        "timezone": "Asia/Seoul",
                    },
                    mutation=True,
                ).body["project"]
                preflight = client.request(
                    "POST",
                    "/v1/scenarios:preflight",
                    payload={
                        "project_id": project["id"],
                        "scenario": source,
                        "parameters": {},
                        "actor": "operator",
                        "seed": 91,
                    },
                    mutation=True,
                ).body["preflight"]
                approval = client.request(
                    "POST",
                    f"/v1/scenario-preflights/{preflight['preflight_id']}:approve",
                    payload={"approver": "operator"},
                    mutation=True,
                )
                execution = client.request(
                    "POST",
                    f"/v1/scenario-preflights/{preflight['preflight_id']}:run",
                    payload={"actor": "operator", "seed": 91},
                    mutation=True,
                )

                self.assertEqual(approval.status, 200)
                self.assertEqual(execution.status, 200, str(execution.body))
                result = execution.body["execution"]
                self.assertEqual(result["run"]["state"], "PASSED")
                self.assertEqual(
                    {item["step_key"]: item["state"] for item in result["steps"]},
                    {"collector": "PASSED", "generate": "PASSED", "stop": "PASSED"},
                )
                self.assertEqual(runtime._flow.list_collectors(project["id"]), ())
                self.assertGreaterEqual(
                    len(
                        client.request(
                            "GET",
                            f"/v1/flow/observations?project_id={project['id']}&limit=20",
                        ).body["items"]
                    ),
                    1,
                )
            finally:
                runtime.close()

    def test_scenario_api_validates_preflights_executes_and_commits_steps(self) -> None:
        source = """schema_version: "1.0"
id: gui-smoke
name: GUI smoke
run_timeout: 10s
safety:
  classes: [READ_ONLY]
setup: []
steps:
  - id: compare
    action: assert.equals
    with:
      actual: "${params.expected}"
      expected: ready
assertions: []
cleanup:
  - id: cleanup
    action: core.pass
"""
        with tempfile.TemporaryDirectory() as directory:
            runtime = WorkbenchRuntime(
                WorkbenchRuntimeConfig(
                    Path(directory),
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
                    payload={
                        "name": "Scenario GUI Lab",
                        "owner": "local",
                        "timezone": "Asia/Seoul",
                    },
                    mutation=True,
                ).body["project"]
                validation = client.request(
                    "POST",
                    "/v1/scenarios:validate",
                    payload={"source": source},
                    mutation=True,
                )
                action_names = {
                    item["action"]
                    for item in client.request("GET", "/v1/scenario-actions").body["items"]
                }
                self.assertTrue(
                    {
                        "syslog.listener.start",
                        "syslog.generate",
                        "file.server.start",
                        "file.transfer",
                        "flow.collector.start",
                        "flow.generate",
                        "ntp.responder.start",
                        "ntp.query",
                        "radius.server.start",
                        "radius.peer.start",
                        "radius.nas",
                        "radius.coa",
                        "tacacs.server.start",
                        "tacacs.generate",
                    }
                    <= action_names
                )
                preflight_response = client.request(
                    "POST",
                    "/v1/scenarios:preflight",
                    payload={
                        "project_id": project["id"],
                        "scenario": source,
                        "parameters": {"expected": "ready"},
                        "actor": "operator",
                        "seed": 42,
                    },
                    mutation=True,
                )
                self.assertEqual(
                    preflight_response.status, 200, str(preflight_response.body)
                )
                preflight = preflight_response.body["preflight"]
                execution = client.request(
                    "POST",
                    f"/v1/scenario-preflights/{preflight['preflight_id']}:run",
                    payload={"actor": "operator", "seed": 42},
                    mutation=True,
                ).body["execution"]
                run_id = execution["run"]["id"]
                stored_steps = client.request(
                    "GET", f"/v1/runs/{run_id}/steps"
                ).body["items"]
                manifest = client.request("GET", f"/v1/runs/{run_id}/manifest")

                self.assertEqual(validation.status, 200)
                self.assertTrue(validation.body["validation"]["valid"])
                self.assertFalse(preflight["approval_required"])
                self.assertEqual(execution["run"]["state"], "PASSED")
                self.assertEqual(
                    {item["step_key"]: item["state"] for item in stored_steps},
                    {"compare": "PASSED", "cleanup": "PASSED"},
                )
                self.assertEqual(manifest.status, 200)
                export_response = client.request(
                    "POST",
                    "/v1/exports",
                    payload={"format": "bundle", "run_id": run_id},
                    mutation=True,
                )
                export_job = export_response.body["job"]
                export_status = client.request(
                    "GET", f"/v1/exports/{export_job['id']}"
                )
                download = client.download(str(export_job["download_path"]))
                bundle_verification = verify_evidence_bundle(
                    download.content,
                    expected_run_id=run_id,
                )

                self.assertEqual(export_response.status, 202, str(export_response.body))
                self.assertEqual(export_job["state"], "COMPLETED")
                self.assertEqual(export_job["bundle_policy"], "default-secret-excluding/v1")
                self.assertEqual(export_status.body["job"]["sha256"], export_job["sha256"])
                self.assertEqual(download.headers["content-type"], "application/zip")
                self.assertEqual(download.headers["x-content-sha256"], export_job["sha256"])
                self.assertEqual(len(download.content), export_job["size_bytes"])
                self.assertTrue(bundle_verification.valid, bundle_verification.issues)
                direct_run = client.request(
                    "POST",
                    "/v1/runs",
                    payload={
                        "project_id": project["id"],
                        "scenario": source,
                        "parameters": {"expected": "ready"},
                        "wait": True,
                    },
                    mutation=True,
                )
                self.assertEqual(direct_run.status, 201)
                self.assertEqual(direct_run.body["run"]["state"], "PASSED")

                guarded_source = """schema_version: "1.0"
id: guarded-gui-smoke
name: Guarded GUI smoke
run_timeout: 10s
safety:
  classes: [CONFIGURATION_CHANGE]
setup: []
steps:
  - id: guarded-command
    action: cli.execute
    target: missing-endpoint
    with:
      command: show version
assertions: []
cleanup: []
"""
                guarded = client.request(
                    "POST",
                    "/v1/scenarios:preflight",
                    payload={
                        "project_id": project["id"],
                        "scenario": guarded_source,
                        "parameters": {},
                        "actor": "operator",
                        "seed": 43,
                    },
                    mutation=True,
                ).body["preflight"]
                blocked = client.request(
                    "POST",
                    f"/v1/scenario-preflights/{guarded['preflight_id']}:run",
                    payload={"actor": "operator", "seed": 43},
                    mutation=True,
                )
                approval = client.request(
                    "POST",
                    f"/v1/scenario-preflights/{guarded['preflight_id']}:approve",
                    payload={"approver": "operator"},
                    mutation=True,
                )

                self.assertTrue(guarded["approval_required"])
                self.assertEqual(blocked.status, 409)
                self.assertEqual(
                    blocked.body["error"]["code"], "SCENARIO_APPROVAL_REQUIRED"
                )
                self.assertEqual(approval.status, 200)
                self.assertEqual(len(approval.body["approval"]["binding_hash"]), 64)
            finally:
                runtime.close()

    def test_inventory_import_api_previews_and_atomically_commits_csv(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            runtime = WorkbenchRuntime(
                WorkbenchRuntimeConfig(
                    Path(directory),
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
                    payload={
                        "name": "Inventory Import Lab",
                        "owner": "local",
                        "timezone": "Asia/Seoul",
                    },
                    mutation=True,
                ).body["project"]
                content = (
                    "name,mgmt_host,resolved_ip,vendor,product,os,release,cli_mode,tags\n"
                    "imported-router,127.0.0.21,127.0.0.21,Fixture,R1,FixtureOS,1.0,ssh,lab;csv\n"
                )
                preview_response = client.request(
                    "POST",
                    f"/v1/projects/{project['id']}/inventory-imports:dry-run",
                    payload={"source_format": "csv", "content": content},
                    mutation=True,
                )
                preview = preview_response.body["inventory_import"]
                operations = preview_response.body["preview"]

                self.assertEqual(preview_response.status, 200)
                self.assertEqual((operations["creates"], operations["updates"]), (1, 0))
                self.assertEqual(operations["operations"][0]["action"], "CREATE")
                self.assertEqual(
                    client.request(
                        "GET", f"/v1/projects/{project['id']}/devices"
                    ).body["items"],
                    [],
                )

                commit = client.request(
                    "POST",
                    f"/v1/projects/{project['id']}/inventory-imports:commit",
                    payload={
                        "import_id": preview["id"],
                        "preview_hash": preview["preview_hash"],
                        "expected_project_version": preview["base_project_version"],
                    },
                    if_match=preview["base_project_version"],
                    mutation=True,
                )
                devices = client.request(
                    "GET", f"/v1/projects/{project['id']}/devices"
                ).body["items"]

                self.assertEqual(commit.status, 200)
                self.assertEqual(commit.body["project"]["state_version"], 1)
                self.assertEqual([item["name"] for item in devices], ["imported-router"])
                self.assertEqual(devices[0]["tags"], ["lab", "csv"])
            finally:
                runtime.close()

    def test_tacacs_api_executes_aaa_loopback_and_protects_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            runtime = WorkbenchRuntime(
                WorkbenchRuntimeConfig(
                    Path(directory),
                    Path(__file__).parents[1]
                    / "docs"
                    / "requirements"
                    / "build-capability-manifest.json",
                )
            )
            shared_secret = "tacacs-shared-secret-canary"
            user_password = "tacacs-user-password-canary"
            otp = "tacacs-otp-canary"
            try:
                client = runtime.client(timeout_seconds=30)
                project = client.request(
                    "POST",
                    "/v1/projects",
                    payload={"name": "TACACS Lab", "owner": "local", "timezone": "Asia/Seoul"},
                    mutation=True,
                ).body["project"]
                credential = client.request(
                    "POST",
                    "/v1/credentials",
                    payload={
                        "kind": "TACACS_SHARED_SECRET",
                        "label": "TACACS loopback secret",
                        "shared_secret": shared_secret,
                    },
                    mutation=True,
                ).body["credential"]
                server = client.request(
                    "POST",
                    "/v1/tacacs/servers/start",
                    payload={
                        "project_id": project["id"],
                        "port": 0,
                        "credential_ref_id": credential["credential_id"],
                        "username": "alice",
                        "password": user_password,
                        "otp": otp,
                        "authorized_command": "show",
                        "authorized_argument": "version",
                        "lease_seconds": 300,
                        "max_requests_per_second": 100,
                        "max_connections": 8,
                        "max_sessions_per_connection": 16,
                        "idle_timeout_seconds": 30,
                        "response_delay_ms": 0,
                        "drop_every_n": 0,
                        "disconnect_every_n": 0,
                        "lab_opt_in": True,
                    },
                    mutation=True,
                ).body["server"]

                common = {
                    "project_id": project["id"],
                    "destination_port": server["port"],
                    "credential_ref_id": credential["credential_id"],
                    "username": "alice",
                    "password": user_password,
                    "otp": otp,
                    "auth_type": "ascii",
                    "command": "show",
                    "command_argument": "version",
                    "accounting_event": "start",
                    "task_id": "task-1",
                    "count": 1,
                    "sessions_per_second": 10,
                    "timeout_seconds": 1,
                    "seed": 11,
                    "single_connection": True,
                    "lab_opt_in": True,
                }
                receipts = []
                for action in ("authentication", "authorization", "accounting"):
                    response = client.request(
                        "POST",
                        "/v1/tacacs/generator/run",
                        payload={**common, "action": action},
                        mutation=True,
                    )
                    self.assertEqual(response.status, 200)
                    receipts.append(response.body["receipt"])

                running_server = client.request(
                    "GET", f"/v1/tacacs/servers?project_id={project['id']}"
                ).body["items"][0]
                stored_receipts = client.request(
                    "GET", f"/v1/tacacs/receipts?project_id={project['id']}"
                ).body["items"]
                evidence = client.request(
                    "GET", f"/v1/tacacs/receipts/{receipts[-1]['receipt_id']}/evidence"
                ).body["evidence"]

                self.assertEqual([item["status"] for item in receipts], ["PASSED"] * 3)
                self.assertEqual(
                    [item["result"]["generator"]["sessions"][0]["status"] for item in receipts],
                    ["pass", "pass_add", "success"],
                )
                self.assertGreaterEqual(len(running_server["ledger"]), 3)
                self.assertEqual(len(stored_receipts), 3)
                serialized = str((running_server, receipts, stored_receipts, evidence))
                self.assertNotIn(shared_secret, serialized)
                self.assertNotIn(user_password, serialized)
                self.assertNotIn(otp, serialized)
            finally:
                runtime.close()

    def test_radius_api_executes_access_accounting_and_coa_loopback(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            runtime = WorkbenchRuntime(
                WorkbenchRuntimeConfig(
                    Path(directory),
                    Path(__file__).parents[1]
                    / "docs"
                    / "requirements"
                    / "build-capability-manifest.json",
                )
            )
            shared_secret = "radius-shared-secret-canary"
            user_password = "radius-user-password-canary"
            try:
                client = runtime.client(timeout_seconds=30)
                project = client.request(
                    "POST",
                    "/v1/projects",
                    payload={"name": "RADIUS Lab", "owner": "local", "timezone": "Asia/Seoul"},
                    mutation=True,
                ).body["project"]
                credential = client.request(
                    "POST",
                    "/v1/credentials",
                    payload={
                        "kind": "RADIUS_SHARED_SECRET",
                        "label": "RADIUS loopback secret",
                        "shared_secret": shared_secret,
                    },
                    mutation=True,
                ).body["credential"]
                server = client.request(
                    "POST",
                    "/v1/radius/servers/start",
                    payload={
                        "project_id": project["id"],
                        "port": 0,
                        "credential_ref_id": credential["credential_id"],
                        "username": "alice",
                        "password": user_password,
                        "default_outcome": "accept",
                        "lease_seconds": 300,
                        "max_requests_per_second": 100,
                        "max_packets": 100,
                        "primary_delay_ms": 0,
                        "drop_every_n": 0,
                        "lab_opt_in": True,
                    },
                    mutation=True,
                ).body["server"]
                access = client.request(
                    "POST",
                    "/v1/radius/nas/run",
                    payload={
                        "project_id": project["id"],
                        "destination_port": server["port"],
                        "credential_ref_id": credential["credential_id"],
                        "action": "access",
                        "username": "alice",
                        "password": user_password,
                        "auth_method": "pap",
                        "accounting_event": "start",
                        "session_id": "session-1",
                        "count": 1,
                        "requests_per_second": 10,
                        "duplicate_count": 1,
                        "timeout_seconds": 1,
                        "seed": 7,
                        "lab_opt_in": True,
                    },
                    mutation=True,
                ).body["receipt"]
                accounting = client.request(
                    "POST",
                    "/v1/radius/nas/run",
                    payload={
                        "project_id": project["id"],
                        "destination_port": server["port"],
                        "credential_ref_id": credential["credential_id"],
                        "action": "accounting",
                        "username": "alice",
                        "password": "",
                        "auth_method": "pap",
                        "accounting_event": "start",
                        "session_id": "session-1",
                        "count": 1,
                        "requests_per_second": 10,
                        "duplicate_count": 0,
                        "timeout_seconds": 1,
                        "seed": 8,
                        "lab_opt_in": True,
                    },
                    mutation=True,
                ).body["receipt"]
                peer = client.request(
                    "POST",
                    "/v1/radius/peers/start",
                    payload={
                        "project_id": project["id"],
                        "port": 0,
                        "credential_ref_id": credential["credential_id"],
                        "outcome": "ack",
                        "error_cause": 503,
                        "lab_opt_in": True,
                    },
                    mutation=True,
                ).body["peer"]
                coa = client.request(
                    "POST",
                    "/v1/radius/coa/run",
                    payload={
                        "project_id": project["id"],
                        "destination_port": peer["port"],
                        "credential_ref_id": credential["credential_id"],
                        "action": "coa",
                        "selector_name": "Acct-Session-Id",
                        "selector_value": "session-1",
                        "duplicate_count": 1,
                        "replay_count": 0,
                        "requests_per_second": 10,
                        "timeout_seconds": 1,
                        "seed": 9,
                        "lab_opt_in": True,
                    },
                    mutation=True,
                ).body["receipt"]

                running_server = client.request(
                    "GET", f"/v1/radius/servers?project_id={project['id']}"
                ).body["items"][0]
                running_peer = client.request(
                    "GET", f"/v1/radius/peers?project_id={project['id']}"
                ).body["items"][0]
                evidence = client.request(
                    "GET", f"/v1/radius/receipts/{coa['receipt_id']}/evidence"
                ).body["evidence"]
                receipts = client.request(
                    "GET", f"/v1/radius/receipts?project_id={project['id']}"
                ).body["items"]

                self.assertEqual(access["status"], "PASSED")
                self.assertEqual(
                    access["result"]["generator"]["workflows"][0]["status"], "accepted"
                )
                self.assertEqual(accounting["status"], "PASSED")
                self.assertEqual(
                    accounting["result"]["generator"]["workflows"][0]["status"],
                    "acknowledged",
                )
                self.assertEqual(coa["status"], "PASSED")
                self.assertEqual(coa["result"]["originator"]["workflows"][0]["status"], "ack")
                self.assertGreaterEqual(running_server["stats"]["duplicates"], 1)
                self.assertEqual(running_server["stats"]["accounting_records"], 1)
                self.assertGreaterEqual(len(running_server["ledger"]), 3)
                self.assertEqual(running_peer["stats"]["duplicates"], 1)
                self.assertEqual(len(receipts), 3)
                serialized = str((access, accounting, coa, evidence, receipts))
                self.assertNotIn(shared_secret, serialized)
                self.assertNotIn(user_password, serialized)
            finally:
                runtime.close()

    def test_ntp_api_queries_virtual_clock_responder_and_protects_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runtime = WorkbenchRuntime(
                WorkbenchRuntimeConfig(
                    root,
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
                    payload={
                        "name": "NTP Lab",
                        "owner": "local",
                        "timezone": "Asia/Seoul",
                    },
                    mutation=True,
                ).body["project"]
                overlong = client.request(
                    "POST",
                    "/v1/ntp/query",
                    payload={
                        "project_id": project["id"],
                        "server_host": "127.0.0.1",
                        "server_port": 12_312,
                        "sample_count": 99,
                        "timeout_seconds": 10,
                        "max_retries": 5,
                        "sample_interval_seconds": 5,
                    },
                    mutation=True,
                )
                self.assertEqual(overlong.status, 400)
                self.assertEqual(overlong.body["error"]["code"], "NTP_QUERY_DURATION_INVALID")
                responder = client.request(
                    "POST",
                    "/v1/ntp/responders/start",
                    payload={
                        "project_id": project["id"],
                        "port": 0,
                        "lease_seconds": 30,
                        "max_requests_per_second": 100,
                        "offset_ns": 250_000_000,
                        "drift_ppb": 1_000,
                        "jitter_ns": 100_000,
                        "jitter_seed": 7,
                        "stratum": 2,
                        "leap_indicator": 0,
                        "response_delay_ms": 1,
                        "drop_every_n": 0,
                        "malformed_every_n": 0,
                        "lab_opt_in": True,
                    },
                    mutation=True,
                ).body["responder"]
                receipt = client.request(
                    "POST",
                    "/v1/ntp/query",
                    payload={
                        "project_id": project["id"],
                        "server_host": responder["host"],
                        "server_port": responder["port"],
                        "sample_count": 3,
                        "timeout_seconds": 0.2,
                        "max_retries": 0,
                        "sample_interval_seconds": 0,
                    },
                    mutation=True,
                ).body["receipt"]
                query = receipt["result"]["query"]
                self.assertEqual(receipt["status"], "PASSED")
                self.assertEqual(query["valid_sample_count"], 3)
                self.assertLessEqual(
                    abs(query["median_offset_ns"] - 250_000_000),
                    query["acceptance_tolerance_ns"],
                )
                evidence = client.request(
                    "GET",
                    f"/v1/ntp/receipts/{receipt['receipt_id']}/evidence",
                ).body["evidence"]
                self.assertEqual(
                    evidence["result"]["mutation_boundary"]["host_clock_discipline"],
                    "forbidden",
                )
                self.assertEqual(len(evidence["result"]["query"]["samples"][0]["request_raw"]), 96)
                running = client.request(
                    "GET", f"/v1/ntp/responders?project_id={project['id']}"
                ).body["items"][0]
                self.assertEqual(running["stats"]["sent"], 3)
                self.assertEqual(len(running["ledger"]), 3)
                stopped = client.request(
                    "POST",
                    f"/v1/ntp/responders/{responder['responder_id']}/stop",
                    payload={},
                    mutation=True,
                ).body["responder"]
                self.assertEqual(stopped["state"], "STOPPED")
            finally:
                runtime.close()

    def test_flow_api_collects_v5_v9_and_ipfix_observations(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runtime = WorkbenchRuntime(
                WorkbenchRuntimeConfig(
                    root,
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
                    payload={
                        "name": "Flow Lab",
                        "owner": "local",
                        "timezone": "Asia/Seoul",
                    },
                    mutation=True,
                ).body["project"]
                receipts: list[dict[str, object]] = []
                collector_ids: list[str] = []
                for protocol in ("netflow-v5", "netflow-v9", "ipfix"):
                    collector = client.request(
                        "POST",
                        "/v1/flow/collectors/start",
                        payload={
                            "project_id": project["id"],
                            "protocol": protocol,
                            "bind_host": "0.0.0.0",
                            "port": 0,
                            "lab_opt_in": True,
                        },
                        mutation=True,
                    ).body["collector"]
                    collector_ids.append(str(collector["collector_id"]))
                    response = client.request(
                        "POST",
                        "/v1/flow/generate",
                        payload={
                            "collector_id": collector["collector_id"],
                            "unit_count": 2,
                            "records_per_unit": 2,
                            "seed": 77,
                            "initial_sequence": 100,
                            "include_options": protocol != "netflow-v5",
                            "include_redefinition": protocol == "netflow-v9",
                            "include_reboot": True,
                            "rate_per_second": 500,
                            "lab_opt_in": True,
                        },
                        mutation=True,
                    )
                    self.assertEqual(response.status, 200)
                    receipts.append(response.body["receipt"])

                observations = client.request(
                    "GET", f"/v1/flow/observations?project_id={project['id']}&limit=200"
                )
                evidence = client.request(
                    "GET",
                    f"/v1/flow/receipts/{receipts[-1]['receipt_id']}/evidence",
                )
                protocols = {item["wire_protocol"] for item in observations.body["items"]}
                self.assertEqual(protocols, {"netflow-v5", "netflow-v9", "ipfix"})
                self.assertTrue(
                    any(item["record_count"] > 0 for item in observations.body["items"])
                )
                self.assertEqual(
                    evidence.body["evidence"]["result"]["replay"]["sent_data_records"],
                    5,
                )
                self.assertTrue(any(item["template_events"] for item in observations.body["items"]))
                for collector_id in collector_ids:
                    stopped = client.request(
                        "POST",
                        f"/v1/flow/collectors/{collector_id}/stop",
                        payload={},
                        mutation=True,
                    )
                    self.assertEqual(stopped.body["collector"]["state"], "STOPPED")
                cleared = client.request(
                    "POST",
                    "/v1/flow/observations/clear",
                    payload={"project_id": project["id"]},
                    mutation=True,
                )
                self.assertEqual(cleared.status, 200)
                self.assertGreater(cleared.body["result"]["deleted_count"], 0)
                empty = client.request(
                    "GET", f"/v1/flow/observations?project_id={project['id']}&limit=200"
                )
                self.assertEqual(empty.body["items"], [])
            finally:
                runtime.close()

    def test_file_transfer_api_runs_ftp_and_tftp_loopback_workflows(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            server_root = root / "server"
            server_root.mkdir()
            source = root / "upload.bin"
            source.write_bytes(b"netverify-file-transfer")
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
                    payload={
                        "name": "File Transfer Lab",
                        "owner": "local",
                        "timezone": "Asia/Seoul",
                    },
                    mutation=True,
                ).body["project"]
                credential = client.request(
                    "POST",
                    "/v1/credentials",
                    payload={
                        "kind": "FILE_TRANSFER_PASSWORD",
                        "label": "loopback-ftp",
                        "username": "operator",
                        "password": "file-transfer-secret",
                    },
                    mutation=True,
                ).body["credential"]

                ftp_server = client.request(
                    "POST",
                    "/v1/file-transfer/servers/start",
                    payload={
                        "project_id": project["id"],
                        "protocol": "ftp",
                        "root_path": str(server_root),
                        "port": 0,
                        "credential_ref_id": credential["credential_id"],
                        "allow_overwrite": True,
                        "passive_port_min": 50450,
                        "passive_port_max": 50460,
                        "lab_opt_in": True,
                    },
                    mutation=True,
                ).body["server"]
                ftp_upload = client.request(
                    "POST",
                    "/v1/file-transfer/execute",
                    payload={
                        "project_id": project["id"],
                        "protocol": "ftp",
                        "host": "127.0.0.1",
                        "port": ftp_server["port"],
                        "operation": "upload",
                        "credential_ref_id": credential["credential_id"],
                        "remote_path": "ftp-upload.bin",
                        "local_path": str(source),
                        "data_mode": "passive",
                        "transfer_mode": "image",
                        "verify_redownload": True,
                        "allow_overwrite": False,
                        "cipher_allowlist": [],
                        "lab_opt_in": True,
                    },
                    mutation=True,
                )
                ftp_listing = client.request(
                    "POST",
                    "/v1/file-transfer/execute",
                    payload={
                        "project_id": project["id"],
                        "protocol": "ftp",
                        "host": "127.0.0.1",
                        "port": ftp_server["port"],
                        "operation": "list",
                        "credential_ref_id": credential["credential_id"],
                        "data_mode": "passive",
                        "transfer_mode": "image",
                        "cipher_allowlist": [],
                        "lab_opt_in": True,
                    },
                    mutation=True,
                )
                ftp_directory = ftp_listing.body["receipt"]["result"]["directory"]
                ftp_mkdir = client.request(
                    "POST",
                    "/v1/file-transfer/execute",
                    payload={
                        "project_id": project["id"],
                        "protocol": "ftp",
                        "host": "127.0.0.1",
                        "port": ftp_server["port"],
                        "operation": "mkdir",
                        "credential_ref_id": credential["credential_id"],
                        "remote_path": "/archive",
                        "data_mode": "passive",
                        "transfer_mode": "image",
                        "cipher_allowlist": [],
                        "lab_opt_in": True,
                    },
                    mutation=True,
                )
                ftp_listing_after_mkdir = client.request(
                    "POST",
                    "/v1/file-transfer/execute",
                    payload={
                        "project_id": project["id"],
                        "protocol": "ftp",
                        "host": "127.0.0.1",
                        "port": ftp_server["port"],
                        "operation": "list",
                        "credential_ref_id": credential["credential_id"],
                        "remote_path": "/",
                        "data_mode": "passive",
                        "transfer_mode": "image",
                        "cipher_allowlist": [],
                        "lab_opt_in": True,
                    },
                    mutation=True,
                )
                ftp_download_path = root / "ftp-downloaded.bin"
                ftp_download = client.request(
                    "POST",
                    "/v1/file-transfer/execute",
                    payload={
                        "project_id": project["id"],
                        "protocol": "ftp",
                        "host": "127.0.0.1",
                        "port": ftp_server["port"],
                        "operation": "download",
                        "credential_ref_id": credential["credential_id"],
                        "remote_path": "/ftp-upload.bin",
                        "local_path": str(ftp_download_path),
                        "data_mode": "passive",
                        "transfer_mode": "image",
                        "allow_overwrite": False,
                        "cipher_allowlist": [],
                        "lab_opt_in": True,
                    },
                    mutation=True,
                )

                tftp_server = client.request(
                    "POST",
                    "/v1/file-transfer/servers/start",
                    payload={
                        "project_id": project["id"],
                        "protocol": "tftp",
                        "root_path": str(server_root),
                        "port": 0,
                        "allow_overwrite": True,
                        "passive_port_min": 50450,
                        "passive_port_max": 50460,
                        "lab_opt_in": True,
                    },
                    mutation=True,
                ).body["server"]
                tftp_upload = client.request(
                    "POST",
                    "/v1/file-transfer/execute",
                    payload={
                        "project_id": project["id"],
                        "protocol": "tftp",
                        "host": "127.0.0.1",
                        "port": tftp_server["port"],
                        "operation": "wrq",
                        "remote_path": "tftp-upload.bin",
                        "local_path": str(source),
                        "verify_redownload": True,
                        "allow_overwrite": True,
                        "cipher_allowlist": [],
                        "lab_opt_in": True,
                    },
                    mutation=True,
                )
                downloaded = root / "tftp-downloaded.bin"
                tftp_download = client.request(
                    "POST",
                    "/v1/file-transfer/execute",
                    payload={
                        "project_id": project["id"],
                        "protocol": "tftp",
                        "host": "127.0.0.1",
                        "port": tftp_server["port"],
                        "operation": "rrq",
                        "remote_path": "tftp-upload.bin",
                        "local_path": str(downloaded),
                        "verify_redownload": True,
                        "allow_overwrite": False,
                        "cipher_allowlist": [],
                        "lab_opt_in": True,
                    },
                    mutation=True,
                )
                evidence = client.request(
                    "GET",
                    "/v1/file-transfer/receipts/"
                    f"{tftp_download.body['receipt']['receipt_id']}/evidence",
                )

                self.assertEqual(ftp_upload.status, 200)
                self.assertIn("ftp-upload.bin", ftp_listing.body["receipt"]["result"]["listing"])
                self.assertEqual(ftp_directory["path"], "/")
                self.assertEqual(ftp_directory["entries"][0]["name"], "ftp-upload.bin")
                self.assertFalse(ftp_directory["entries"][0]["is_directory"])
                self.assertEqual(ftp_mkdir.status, 200)
                entries_after_mkdir = ftp_listing_after_mkdir.body["receipt"]["result"][
                    "directory"
                ]["entries"]
                self.assertEqual(entries_after_mkdir[0]["name"], "archive")
                self.assertTrue(entries_after_mkdir[0]["is_directory"])
                self.assertEqual(ftp_download.status, 200)
                self.assertEqual(ftp_download_path.read_bytes(), source.read_bytes())
                self.assertEqual(tftp_upload.status, 200)
                self.assertEqual(downloaded.read_bytes(), source.read_bytes())
                self.assertEqual(
                    evidence.body["evidence"]["result"]["ledger"]["result"], "complete"
                )
                self.assertNotIn("file-transfer-secret", repr(evidence.body))
            finally:
                runtime.close()

    def test_local_api_persists_project_credential_and_netconf_target(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runtime = WorkbenchRuntime(
                WorkbenchRuntimeConfig(
                    root,
                    Path(__file__).parents[1]
                    / "docs"
                    / "requirements"
                    / "build-capability-manifest.json",
                )
            )
            try:
                self._verify_runtime(runtime)
            finally:
                runtime.close()

    def _verify_runtime(self, runtime: WorkbenchRuntime) -> None:
        client = runtime.client()

        health = client.request("GET", "/v1/health")
        project = client.request(
            "POST",
            "/v1/projects",
            payload={"name": "Local Lab", "owner": "local", "timezone": "Asia/Seoul"},
            mutation=True,
        ).body["project"]
        credential = client.request(
            "POST",
            "/v1/credentials",
            payload={
                "label": "lab-router",
                "username": "admin",
                "password": "runtime-test-secret",
            },
            mutation=True,
        ).body["credential"]
        device = client.request(
            "POST",
            f"/v1/projects/{project['id']}/devices",
            payload={
                "name": "sr1",
                "mgmt_host": "192.0.2.10",
                "vendor": "Nokia",
                "product": "7750 SR",
            },
            mutation=True,
        ).body["device"]
        endpoint_response = client.request(
            "POST",
            f"/v1/devices/{device['id']}/endpoints",
            payload={
                "protocol": "netconf",
                "role": "management",
                "host": "192.0.2.10",
                "port": 830,
                "transport": "ssh",
                "address_family": "auto",
                "timeout_ms": 15000,
                "trust_policy": {
                    "mode": "pinned-sha256",
                    "pinned_sha256": "SHA256:" + "A" * 43,
                },
                "credential_ref_id": credential["credential_id"],
            },
            mutation=True,
        )
        targets = client.request(
            "GET",
            f"/v1/netconf/targets?project_id={project['id']}",
        )

        self.assertEqual(health.body["status"], "ready")
        self.assertEqual(endpoint_response.status, 201)
        self.assertEqual(targets.status, 200)
        self.assertEqual(targets.body["items"][0]["device_name"], "sr1")
        self.assertEqual(
            targets.body["items"][0]["trust_policy"]["mode"],
            "pinned-sha256",
        )
        self.assertNotIn("runtime-test-secret", str(targets.body))

    def test_local_api_executes_cli_workflow_and_reopens_protected_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runtime = WorkbenchRuntime(
                WorkbenchRuntimeConfig(
                    root,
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
                    payload={"name": "CLI Lab", "owner": "local", "timezone": "Asia/Seoul"},
                    mutation=True,
                ).body["project"]
                credential = client.request(
                    "POST",
                    "/v1/credentials",
                    payload={
                        "kind": "CLI_PASSWORD",
                        "label": "lab-ssh",
                        "username": "admin",
                        "password": "cli-runtime-secret",
                    },
                    mutation=True,
                ).body["credential"]
                device = client.request(
                    "POST",
                    f"/v1/projects/{project['id']}/devices",
                    payload={"name": "sr-cli", "mgmt_host": "192.0.2.20"},
                    mutation=True,
                ).body["device"]
                endpoint = client.request(
                    "POST",
                    f"/v1/devices/{device['id']}/endpoints",
                    payload={
                        "protocol": "ssh",
                        "role": "management",
                        "host": "192.0.2.20",
                        "port": 22,
                        "transport": "ssh",
                        "address_family": "auto",
                        "timeout_ms": 15000,
                        "trust_policy": {
                            "mode": "pinned-sha256",
                            "pinned_sha256": "SHA256:" + "B" * 43,
                            "prompt_pattern": "[>#] ?$",
                            "encoding": "utf-8",
                        },
                        "credential_ref_id": credential["credential_id"],
                    },
                    mutation=True,
                ).body["endpoint"]

                mocked = AsyncMock(
                    return_value=(
                        "TiMOS-B-24.3.R1\nSystem Up Time: 2 days",
                        {"auth_method": "password", "trust_mode": "pinned-sha256"},
                        {"omitted_secret_input_count": 0, "events": []},
                    )
                )
                with patch.object(CliWorkbenchService, "_execute_ssh", new=mocked):
                    response = client.request(
                        "POST",
                        "/v1/cli/execute",
                        payload={
                            "endpoint_id": endpoint["id"],
                            "command": "show version",
                            "channel_mode": "shell",
                            "telnet_lab_opt_in": False,
                        },
                        mutation=True,
                    )

                receipt = response.body["receipt"]
                targets = client.request("GET", f"/v1/cli/targets?project_id={project['id']}")
                evidence = client.request(
                    "GET", f"/v1/cli/receipts/{receipt['receipt_id']}/evidence"
                )

                self.assertEqual(response.status, 200)
                self.assertEqual(receipt["status"], "PASSED")
                self.assertEqual(receipt["protocol"], "ssh")
                self.assertIn("TiMOS", receipt["normalized_output"])
                self.assertEqual(targets.body["items"][0]["device_name"], "sr-cli")
                self.assertEqual(evidence.body["evidence"]["command"], "show version")
                self.assertNotIn("cli-runtime-secret", str(receipt))
            finally:
                runtime.close()


class WorkbenchCliLoopbackTests(unittest.IsolatedAsyncioTestCase):
    async def test_runtime_executes_real_mock_ssh_and_telnet_clients(self) -> None:
        username = "mock-user"
        password = secrets.token_urlsafe(24)
        ssh_controller = await CliMockProcessController.start(
            _cli_scenario("workbench-ssh", CliMockProtocol.SSH),
            CliMockCredential(username, SecretValue(password)),
        )
        telnet_controller = await CliMockProcessController.start(
            _cli_scenario("workbench-telnet", CliMockProtocol.TELNET),
            CliMockCredential(username, SecretValue(password)),
        )
        self.addAsyncCleanup(ssh_controller.close)
        self.addAsyncCleanup(telnet_controller.close)

        with tempfile.TemporaryDirectory() as directory:
            runtime = WorkbenchRuntime(
                WorkbenchRuntimeConfig(
                    Path(directory),
                    Path(__file__).parents[1]
                    / "docs"
                    / "requirements"
                    / "build-capability-manifest.json",
                )
            )
            try:
                ssh_receipt = await self._execute_target(
                    runtime,
                    project_name="SSH Workbench",
                    protocol="ssh",
                    host=ssh_controller.ready.bind_host,
                    port=ssh_controller.ready.bind_port,
                    password=password,
                    settings={
                        "mode": "pinned-sha256",
                        "pinned_sha256": ssh_controller.ready.host_key_fingerprint,
                        "prompt_pattern": "mock> ?$",
                        "encoding": "utf-8",
                    },
                    telnet_lab_opt_in=False,
                )
                telnet_receipt = await self._execute_target(
                    runtime,
                    project_name="Telnet Workbench",
                    protocol="telnet",
                    host=telnet_controller.ready.bind_host,
                    port=telnet_controller.ready.bind_port,
                    password=password,
                    settings={
                        "mode": "signed-lab",
                        "prompt_pattern": "mock> ?$",
                        "username_prompt_pattern": "Username: ?$",
                        "password_prompt_pattern": "Password: ?$",
                        "encoding": "utf-8",
                    },
                    telnet_lab_opt_in=True,
                )
            finally:
                runtime.close()

        self.assertEqual(ssh_receipt["status"], "PASSED")
        self.assertEqual(ssh_receipt["normalized_output"], "ok-response")
        self.assertEqual(telnet_receipt["status"], "PASSED")
        self.assertEqual(telnet_receipt["normalized_output"], "ok-response")
        self.assertNotIn(password, str(ssh_receipt))
        self.assertNotIn(password, str(telnet_receipt))

    async def _execute_target(
        self,
        runtime: WorkbenchRuntime,
        *,
        project_name: str,
        protocol: str,
        host: str,
        port: int,
        password: str,
        settings: dict[str, object],
        telnet_lab_opt_in: bool,
    ) -> dict[str, object]:
        def operation() -> dict[str, object]:
            client = runtime.client()
            project = client.request(
                "POST",
                "/v1/projects",
                payload={"name": project_name, "owner": "local", "timezone": "Asia/Seoul"},
                mutation=True,
            ).body["project"]
            credential = client.request(
                "POST",
                "/v1/credentials",
                payload={
                    "kind": "CLI_PASSWORD",
                    "label": project_name,
                    "username": "mock-user",
                    "password": password,
                },
                mutation=True,
            ).body["credential"]
            device = client.request(
                "POST",
                f"/v1/projects/{project['id']}/devices",
                payload={"name": project_name, "mgmt_host": host},
                mutation=True,
            ).body["device"]
            endpoint = client.request(
                "POST",
                f"/v1/devices/{device['id']}/endpoints",
                payload={
                    "protocol": protocol,
                    "role": "management",
                    "host": host,
                    "port": port,
                    "transport": protocol,
                    "address_family": "auto",
                    "timeout_ms": 5000,
                    "trust_policy": settings,
                    "credential_ref_id": credential["credential_id"],
                },
                mutation=True,
            ).body["endpoint"]
            return client.request(
                "POST",
                "/v1/cli/execute",
                payload={
                    "endpoint_id": endpoint["id"],
                    "command": "show ok",
                    "channel_mode": "shell",
                    "telnet_lab_opt_in": telnet_lab_opt_in,
                },
                mutation=True,
            ).body["receipt"]

        return await asyncio.to_thread(operation)


class WorkbenchSnmpLoopbackTests(unittest.IsolatedAsyncioTestCase):
    async def test_runtime_manages_local_v2c_and_v3_agents(self) -> None:
        def available_udp_port() -> int:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener:
                listener.bind(("127.0.0.1", 0))
                return int(listener.getsockname()[1])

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

                async def request(method: str, path: str, **kwargs):
                    return await asyncio.to_thread(client.request, method, path, **kwargs)

                project = (
                    await request(
                        "POST",
                        "/v1/projects",
                        payload={
                            "name": "Local SNMP Agent GUI Lab",
                            "owner": "local",
                            "timezone": "Asia/Seoul",
                        },
                        mutation=True,
                    )
                ).body["project"]

                async def create_endpoint(
                    *,
                    name: str,
                    version: str,
                    credential_payload: dict[str, object],
                ) -> dict[str, object]:
                    credential = (
                        await request(
                            "POST",
                            "/v1/credentials",
                            payload=credential_payload,
                            mutation=True,
                        )
                    ).body["credential"]
                    device = (
                        await request(
                            "POST",
                            f"/v1/projects/{project['id']}/devices",
                            payload={"name": name, "mgmt_host": "127.0.0.1"},
                            mutation=True,
                        )
                    ).body["device"]
                    trust_policy: dict[str, object] = {
                        "version": version,
                        "transport": "udp",
                        "scope": "loopback-lab",
                    }
                    if version == "v3":
                        trust_policy.update(
                            {
                                "security_level": "authPriv",
                                "auth_protocol": "HMAC-SHA-256-192",
                                "privacy_protocol": "AES-128-CFB",
                                "context_name": "",
                            }
                        )
                    return (
                        await request(
                            "POST",
                            f"/v1/devices/{device['id']}/endpoints",
                            payload={
                                "protocol": "snmp",
                                "role": "management",
                                "host": "127.0.0.1",
                                "port": available_udp_port(),
                                "transport": "udp",
                                "address_family": "ipv4",
                                "timeout_ms": 2000,
                                "trust_policy": trust_policy,
                                "credential_ref_id": credential["credential_id"],
                            },
                            mutation=True,
                        )
                    ).body["endpoint"]

                community = "local-agent-community"
                auth_passphrase = "local-agent-auth-passphrase"
                privacy_passphrase = "local-agent-privacy-passphrase"
                v2c_endpoint = await create_endpoint(
                    name="local-v2c-agent",
                    version="v2c",
                    credential_payload={
                        "kind": "SNMP_COMMUNITY",
                        "label": "Local v2c Agent",
                        "community": community,
                    },
                )
                v3_endpoint = await create_endpoint(
                    name="local-v3-agent",
                    version="v3",
                    credential_payload={
                        "kind": "SNMP_USM",
                        "label": "Local v3 Agent",
                        "user_name": "local-agent-usm",
                        "auth_passphrase": auth_passphrase,
                        "privacy_passphrase": privacy_passphrase,
                    },
                )

                async def exercise_agent(
                    *,
                    endpoint: dict[str, object],
                    oid: str,
                    initial: int,
                    changed: int,
                    version: str,
                    fixture: dict[str, object] | None = None,
                    mib_import_id: str = "",
                    restart_state_policy: str = "persist",
                ) -> tuple[object, object, object, object]:
                    started = await request(
                        "POST",
                        "/v1/snmp/agents/start",
                        payload={
                            "endpoint_id": endpoint["id"],
                            "fixture_json": json.dumps(fixture) if fixture is not None else "",
                            "mib_import_id": mib_import_id,
                            "restart_state_policy": restart_state_policy,
                            "lease_seconds": 60,
                            "lab_opt_in": True,
                        },
                        mutation=True,
                    )
                    self.assertEqual(started.status, 201, str(started.body))
                    self.assertEqual(started.body["agent"]["state"], "RUNNING")
                    self.assertEqual(started.body["agent"]["version"], version)

                    read = await request(
                        "POST",
                        "/v1/snmp/read",
                        payload={
                            "endpoint_id": endpoint["id"],
                            "operation": "GET",
                            "oids": oid,
                            "max_repetitions": 10,
                        },
                        mutation=True,
                    )
                    self.assertEqual(read.status, 200, str(read.body))
                    self.assertEqual(
                        read.body["receipt"]["varbinds"][0]["value"]["value"], initial
                    )

                    preflight = await request(
                        "POST",
                        "/v1/snmp/set-preflight",
                        payload={
                            "endpoint_id": endpoint["id"],
                            "oid": oid,
                            "value_type": "INTEGER",
                            "value": str(changed),
                        },
                        mutation=True,
                    )
                    approval = preflight.body["preflight"]
                    applied = await request(
                        "POST",
                        "/v1/snmp/set",
                        payload={
                            "endpoint_id": endpoint["id"],
                            "oid": oid,
                            "value_type": "INTEGER",
                            "value": str(changed),
                            "approval_binding_hash": approval["approval_binding_hash"],
                            "approval_expires_at_ns": approval["approval_expires_at_ns"],
                            "lab_opt_in": True,
                        },
                        mutation=True,
                    )
                    self.assertEqual(applied.status, 200, str(applied.body))
                    self.assertEqual(
                        applied.body["receipt"]["varbinds"][0]["value"]["value"],
                        changed,
                    )

                    agents = await request(
                        "GET", f"/v1/snmp/agents?project_id={project['id']}"
                    )
                    running = next(
                        item
                        for item in agents.body["items"]
                        if item["agent_id"] == started.body["agent"]["agent_id"]
                    )
                    self.assertGreaterEqual(running["stats"]["datagrams_received"], 3)
                    self.assertGreaterEqual(running["stats"]["responses_sent"], 3)
                    self.assertEqual(running["stats"]["set_requests"], 1)

                    stopped = await request(
                        "POST",
                        f"/v1/snmp/agents/{running['agent_id']}/stop",
                        payload={},
                        mutation=True,
                    )
                    self.assertEqual(stopped.status, 200, str(stopped.body))
                    self.assertEqual(stopped.body["agent"]["state"], "STOPPED")
                    return started, read, applied, stopped

                v2c_fixture = {
                    "entries": {
                        "1.3.6.1.4.1.55555.40.0": {
                            "type": "INTEGER",
                            "value": 1,
                            "writable": True,
                        },
                        "1.3.6.1.4.1.55555.40.1": {
                            "type": "COUNTER32",
                            "value": 10,
                            "fixture": {
                                "counter_increment": 1,
                                "counter_modulus": 4294967296,
                            },
                        },
                    }
                }
                v3_fixture = {
                    "entries": {
                        "1.3.6.1.4.1.55555.50.0": {
                            "type": "INTEGER",
                            "value": 5,
                            "writable": True,
                        }
                    }
                }
                v2c_results = await exercise_agent(
                    endpoint=v2c_endpoint,
                    oid="1.3.6.1.4.1.55555.40.0",
                    initial=1,
                    changed=2,
                    version="v1/v2c",
                    fixture=v2c_fixture,
                )
                v3_results = await exercise_agent(
                    endpoint=v3_endpoint,
                    oid="1.3.6.1.4.1.55555.50.0",
                    initial=5,
                    changed=6,
                    version="v3",
                    fixture=v3_fixture,
                )
                self.assertEqual(v2c_results[0].body["agent"]["fixture_count"], 1)
                self.assertTrue(
                    v2c_results[3].body["agent"]["evidence"]["policy_id"]
                )
                self.assertTrue(
                    v3_results[3].body["agent"]["evidence"]["persistent_engine_state"]
                )

                mib_source = "NETVERIFY-WORKBENCH-MIB DEFINITIONS ::= BEGIN END"
                mib_source_hash = hashlib.sha256(mib_source.encode()).hexdigest()
                mib_manifest = json.dumps(
                    {
                        "license": "BSD-2-Clause",
                        "mib_source_sha256": mib_source_hash,
                        "module": "NETVERIFY-WORKBENCH-MIB",
                        "revision": "2026-08-07",
                        "schema_version": "snmp-mib-manifest/v1",
                        "source": "approved-local-fixture",
                        "symbols": [
                            {
                                "access": "read-write",
                                "indexes": [],
                                "kind": "scalar",
                                "name": "workbenchScalar",
                                "oid": "1.3.6.1.4.1.55555.80.1.0",
                                "syntax": "INTEGER",
                                "textual_convention": None,
                            },
                            {
                                "access": "read-only",
                                "indexes": [
                                    {"name": "ifIndex", "syntax": "INTEGER"}
                                ],
                                "kind": "column",
                                "name": "workbenchIfName",
                                "oid": "1.3.6.1.4.1.55555.80.2.1.2",
                                "syntax": "OCTET_STRING",
                                "textual_convention": "DisplayString",
                            },
                        ],
                    },
                    sort_keys=True,
                )
                mib_instances = json.dumps(
                    {
                        "instances": [
                            {
                                "symbol": "workbenchScalar",
                                "type": "INTEGER",
                                "value": 7,
                            },
                            {
                                "symbol": "workbenchIfName",
                                "type": "OCTET_STRING",
                                "value": "uplink",
                                "indexes": [{"name": "ifIndex", "value": 3}],
                            },
                        ]
                    },
                    sort_keys=True,
                )
                mib_preflight = await request(
                    "POST",
                    "/v1/snmp/mib-imports/preflight",
                    payload={
                        "endpoint_id": v2c_endpoint["id"],
                        "manifest_json": mib_manifest,
                        "mib_source": mib_source,
                        "instances_json": mib_instances,
                    },
                    mutation=True,
                )
                self.assertEqual(mib_preflight.status, 200, str(mib_preflight.body))
                preview = mib_preflight.body["preflight"]
                self.assertEqual(preview["instance_count"], 2)
                self.assertEqual(preview["writable_count"], 1)

                changed_instances = json.loads(mib_instances)
                changed_instances["instances"][0]["value"] = 9
                rejected = await request(
                    "POST",
                    "/v1/snmp/mib-imports",
                    payload={
                        "endpoint_id": v2c_endpoint["id"],
                        "manifest_json": mib_manifest,
                        "mib_source": mib_source,
                        "instances_json": json.dumps(changed_instances, sort_keys=True),
                        "approval_binding_hash": preview["approval_binding_hash"],
                        "approval_expires_at_ns": preview["approval_expires_at_ns"],
                        "approval_confirmed": True,
                    },
                    mutation=True,
                )
                self.assertEqual(rejected.status, 400, str(rejected.body))
                self.assertEqual(
                    rejected.body["error"]["code"], "SNMP_MIB_IMPORT_APPROVAL_MISMATCH"
                )

                imported = await request(
                    "POST",
                    "/v1/snmp/mib-imports",
                    payload={
                        "endpoint_id": v2c_endpoint["id"],
                        "manifest_json": mib_manifest,
                        "mib_source": mib_source,
                        "instances_json": mib_instances,
                        "approval_binding_hash": preview["approval_binding_hash"],
                        "approval_expires_at_ns": preview["approval_expires_at_ns"],
                        "approval_confirmed": True,
                    },
                    mutation=True,
                )
                self.assertEqual(imported.status, 201, str(imported.body))
                mib_import = imported.body["mib_import"]
                self.assertEqual(mib_import["module"], "NETVERIFY-WORKBENCH-MIB")
                self.assertEqual(len(mib_import["instances"]), 2)
                listed_imports = await request(
                    "GET", f"/v1/snmp/mib-imports?project_id={project['id']}"
                )
                self.assertEqual(
                    listed_imports.body["items"][0]["import_id"], mib_import["import_id"]
                )
                import_evidence = await request(
                    "GET", f"/v1/snmp/receipts/{mib_import['receipt_id']}/evidence"
                )
                self.assertEqual(
                    import_evidence.body["evidence"]["protocol_evidence"]["mib_import"][
                        "import_sha256"
                    ],
                    mib_import["import_sha256"],
                )

                v2c_mib_results = await exercise_agent(
                    endpoint=v2c_endpoint,
                    oid="1.3.6.1.4.1.55555.80.1.0",
                    initial=7,
                    changed=8,
                    version="v1/v2c",
                    mib_import_id=mib_import["import_id"],
                    restart_state_policy="reset",
                )
                v3_mib_results = await exercise_agent(
                    endpoint=v3_endpoint,
                    oid="1.3.6.1.4.1.55555.80.1.0",
                    initial=7,
                    changed=8,
                    version="v3",
                    mib_import_id=mib_import["import_id"],
                )
                self.assertEqual(
                    v2c_mib_results[3].body["agent"]["evidence"]["mib_module"],
                    "NETVERIFY-WORKBENCH-MIB",
                )
                self.assertEqual(
                    v3_mib_results[3].body["agent"]["mib_import"]["module"],
                    "NETVERIFY-WORKBENCH-MIB",
                )
                serialized = (
                    str(v2c_results)
                    + str(v3_results)
                    + str(v2c_mib_results)
                    + str(v3_mib_results)
                    + str(imported.body)
                )
                self.assertNotIn(community, serialized)
                self.assertNotIn(auth_passphrase, serialized)
                self.assertNotIn(privacy_passphrase, serialized)
            finally:
                await asyncio.to_thread(runtime.close)

    async def test_runtime_reads_v2c_and_v3_over_real_tcp_connections(self) -> None:
        v2c_oid = parse_oid("1.3.6.1.4.1.55555.20.0")
        v3_oid = parse_oid("1.3.6.1.4.1.55555.30.0")
        user_name = "tcp-usm-user"
        auth_passphrase = "tcp-auth-passphrase-256"
        privacy_passphrase = "tcp-privacy-passphrase-128"

        async def handle_v2c(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            request = decode_message(await _read_tcp_ber_message(reader))
            writer.write(
                encode_message(
                    version=request.version,
                    community=request.community,
                    pdu_type=SnmpPduType.RESPONSE,
                    request_id=request.request_id,
                    error_status=0,
                    error_index=0,
                    varbinds=(SnmpVarBind(v2c_oid, integer_value(22)),),
                )
            )
            await writer.drain()
            writer.close()
            await writer.wait_closed()

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            agent_salts = SqliteUsmSaltStore(root / "tcp-agent-salts.sqlite3", initial_salt=500)
            credentials = UsmCredentials(
                user_name.encode(),
                SecretValue(auth_passphrase),
                SecretValue(privacy_passphrase),
            )
            v3_agent = SnmpV3MockAgent(
                {v3_oid: integer_value(33)},
                credentials=credentials,
                engine=UsmEngineState(bytes.fromhex("80001370017f000003"), 2, 70),
                salt_store=agent_salts,
                writable_oids=(v3_oid,),
            )

            async def handle_v3(
                reader: asyncio.StreamReader, writer: asyncio.StreamWriter
            ) -> None:
                request = await _read_tcp_ber_message(reader)
                response = asyncio.get_running_loop().create_future()
                v3_agent._datagram_received(
                    request,
                    ("127.0.0.1", 0),
                    _TcpV3ResponseTransport(response),
                )
                writer.write(await asyncio.wait_for(response, timeout=1))
                await writer.drain()
                writer.close()
                await writer.wait_closed()

            v2c_server = await asyncio.start_server(handle_v2c, "127.0.0.1", 0)
            v3_server = await asyncio.start_server(handle_v3, "127.0.0.1", 0)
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

                async def request(method: str, path: str, **kwargs):
                    return await asyncio.to_thread(client.request, method, path, **kwargs)

                project = (
                    await request(
                        "POST",
                        "/v1/projects",
                        payload={
                            "name": "SNMP TCP GUI Lab",
                            "owner": "local",
                            "timezone": "Asia/Seoul",
                        },
                        mutation=True,
                    )
                ).body["project"]

                async def endpoint(
                    *,
                    name: str,
                    port: int,
                    version: str,
                    credential_payload: dict[str, object],
                ) -> dict[str, object]:
                    credential = (
                        await request(
                            "POST",
                            "/v1/credentials",
                            payload=credential_payload,
                            mutation=True,
                        )
                    ).body["credential"]
                    device = (
                        await request(
                            "POST",
                            f"/v1/projects/{project['id']}/devices",
                            payload={"name": name, "mgmt_host": "127.0.0.1"},
                            mutation=True,
                        )
                    ).body["device"]
                    return (
                        await request(
                            "POST",
                            f"/v1/devices/{device['id']}/endpoints",
                            payload={
                                "protocol": "snmp",
                                "role": "management",
                                "host": "127.0.0.1",
                                "port": port,
                                "transport": "tcp",
                                "address_family": "ipv4",
                                "timeout_ms": 2000,
                                "trust_policy": {
                                    "version": version,
                                    "transport": "tcp",
                                    "scope": "loopback-lab",
                                },
                                "credential_ref_id": credential["credential_id"],
                            },
                            mutation=True,
                        )
                    ).body["endpoint"]

                v2c_endpoint = await endpoint(
                    name="tcp-v2c-agent",
                    port=v2c_server.sockets[0].getsockname()[1],
                    version="v2c",
                    credential_payload={
                        "kind": "SNMP_COMMUNITY",
                        "label": "TCP v2c",
                        "community": "tcp-community",
                    },
                )
                v3_endpoint = await endpoint(
                    name="tcp-v3-agent",
                    port=v3_server.sockets[0].getsockname()[1],
                    version="v3",
                    credential_payload={
                        "kind": "SNMP_USM",
                        "label": "TCP v3",
                        "user_name": user_name,
                        "auth_passphrase": auth_passphrase,
                        "privacy_passphrase": privacy_passphrase,
                    },
                )

                async def read(endpoint_id: object, oid: str):
                    return await request(
                        "POST",
                        "/v1/snmp/read",
                        payload={
                            "endpoint_id": endpoint_id,
                            "operation": "GET",
                            "oids": oid,
                            "max_repetitions": 10,
                        },
                        mutation=True,
                    )

                v2c_read = await read(v2c_endpoint["id"], "1.3.6.1.4.1.55555.20.0")
                v3_read = await read(v3_endpoint["id"], "1.3.6.1.4.1.55555.30.0")
                preflight = await request(
                    "POST",
                    "/v1/snmp/set-preflight",
                    payload={
                        "endpoint_id": v3_endpoint["id"],
                        "oid": "1.3.6.1.4.1.55555.30.0",
                        "value_type": "INTEGER",
                        "value": "34",
                    },
                    mutation=True,
                )
                approval = preflight.body["preflight"]
                v3_changed = await request(
                    "POST",
                    "/v1/snmp/set",
                    payload={
                        "endpoint_id": v3_endpoint["id"],
                        "oid": "1.3.6.1.4.1.55555.30.0",
                        "value_type": "INTEGER",
                        "value": "34",
                        "approval_binding_hash": approval["approval_binding_hash"],
                        "approval_expires_at_ns": approval["approval_expires_at_ns"],
                        "lab_opt_in": True,
                    },
                    mutation=True,
                )
                targets = await request(
                    "GET", f"/v1/snmp/targets?project_id={project['id']}"
                )
                notification = await request(
                    "POST",
                    "/v1/snmp/notification-receivers/start",
                    payload={
                        "endpoint_id": v2c_endpoint["id"],
                        "port": 0,
                        "lease_seconds": 60,
                        "lab_opt_in": True,
                    },
                    mutation=True,
                )

                self.assertEqual(v2c_read.status, 200, str(v2c_read.body))
                self.assertEqual(v2c_read.body["receipt"]["varbinds"][0]["value"]["value"], 22)
                self.assertEqual(
                    v2c_read.body["receipt"]["protocol_evidence"]["transport"], "tcp"
                )
                self.assertEqual(v3_read.status, 200, str(v3_read.body))
                self.assertEqual(v3_read.body["receipt"]["varbinds"][0]["value"]["value"], 33)
                self.assertEqual(
                    v3_read.body["receipt"]["protocol_evidence"]["transport"], "tcp"
                )
                self.assertEqual(v3_changed.status, 200, str(v3_changed.body))
                self.assertEqual(
                    v3_changed.body["receipt"]["varbinds"][0]["value"]["value"], 34
                )
                self.assertEqual(
                    v3_changed.body["receipt"]["protocol_evidence"]["transport"], "tcp"
                )
                self.assertEqual(
                    {item["transport"] for item in targets.body["items"]}, {"tcp"}
                )
                self.assertEqual(notification.status, 400)
                self.assertEqual(
                    notification.body["error"]["code"],
                    "SNMP_NOTIFICATION_TRANSPORT_INVALID",
                )
                serialized = str(v2c_read.body) + str(v3_read.body) + str(v3_changed.body)
                self.assertNotIn("tcp-community", serialized)
                self.assertNotIn(auth_passphrase, serialized)
                self.assertNotIn(privacy_passphrase, serialized)
            finally:
                await asyncio.to_thread(runtime.close)
                v2c_server.close()
                v3_server.close()
                await v2c_server.wait_closed()
                await v3_server.wait_closed()
                await v3_agent.close()
                credentials.auth_passphrase.clear()
                credentials.privacy_passphrase.clear()
                agent_salts.close()

    async def test_runtime_uses_v3_usm_authpriv_for_read_and_safe_set(self) -> None:
        writable_oid = parse_oid("1.3.6.1.4.1.55555.3.0")
        user_name = "gui-usm-user"
        auth_passphrase = "auth-passphrase-256"
        privacy_passphrase = "privacy-passphrase-128"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            agent_salts = SqliteUsmSaltStore(root / "agent-salts.sqlite3", initial_salt=100)
            credentials = UsmCredentials(
                user_name.encode(),
                SecretValue(auth_passphrase),
                SecretValue(privacy_passphrase),
            )
            agent = await SnmpV3MockAgent.start(
                {writable_oid: integer_value(1)},
                credentials=credentials,
                engine=UsmEngineState(bytes.fromhex("80001370017f000001"), 1, 50),
                salt_store=agent_salts,
                writable_oids=(writable_oid,),
            )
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

                async def request(method: str, path: str, **kwargs):
                    return await asyncio.to_thread(client.request, method, path, **kwargs)

                project = (
                    await request(
                        "POST",
                        "/v1/projects",
                        payload={
                            "name": "SNMPv3 GUI Lab",
                            "owner": "local",
                            "timezone": "Asia/Seoul",
                        },
                        mutation=True,
                    )
                ).body["project"]
                credential = (
                    await request(
                        "POST",
                        "/v1/credentials",
                        payload={
                            "kind": "SNMP_USM",
                            "label": "GUI USM",
                            "user_name": user_name,
                            "auth_passphrase": auth_passphrase,
                            "privacy_passphrase": privacy_passphrase,
                        },
                        mutation=True,
                    )
                ).body["credential"]
                device = (
                    await request(
                        "POST",
                        f"/v1/projects/{project['id']}/devices",
                        payload={"name": "v3-agent", "mgmt_host": "127.0.0.1"},
                        mutation=True,
                    )
                ).body["device"]
                host, port = agent.local_address
                endpoint = (
                    await request(
                        "POST",
                        f"/v1/devices/{device['id']}/endpoints",
                        payload={
                            "protocol": "snmp",
                            "role": "management",
                            "host": host,
                            "port": port,
                            "transport": "udp",
                            "address_family": "ipv4",
                            "timeout_ms": 2000,
                            "trust_policy": {
                                "version": "v3",
                                "scope": "loopback-lab",
                                "security_level": "authPriv",
                                "auth_protocol": "HMAC-SHA-256-192",
                                "privacy_protocol": "AES-128-CFB",
                                "context_name": "",
                            },
                            "credential_ref_id": credential["credential_id"],
                        },
                        mutation=True,
                    )
                ).body["endpoint"]
                read = await request(
                    "POST",
                    "/v1/snmp/read",
                    payload={
                        "endpoint_id": endpoint["id"],
                        "operation": "GET",
                        "oids": "1.3.6.1.4.1.55555.3.0",
                        "max_repetitions": 10,
                    },
                    mutation=True,
                )
                preflight = await request(
                    "POST",
                    "/v1/snmp/set-preflight",
                    payload={
                        "endpoint_id": endpoint["id"],
                        "oid": "1.3.6.1.4.1.55555.3.0",
                        "value_type": "INTEGER",
                        "value": "2",
                    },
                    mutation=True,
                )
                approval = preflight.body["preflight"]
                changed = await request(
                    "POST",
                    "/v1/snmp/set",
                    payload={
                        "endpoint_id": endpoint["id"],
                        "oid": "1.3.6.1.4.1.55555.3.0",
                        "value_type": "INTEGER",
                        "value": "2",
                        "approval_binding_hash": approval["approval_binding_hash"],
                        "approval_expires_at_ns": approval["approval_expires_at_ns"],
                        "lab_opt_in": True,
                    },
                    mutation=True,
                )

                self.assertEqual(read.status, 200, str(read.body))
                self.assertEqual(read.body["receipt"]["varbinds"][0]["value"]["value"], 1)
                self.assertEqual(read.body["receipt"]["protocol_evidence"]["version"], "v3")
                self.assertEqual(
                    read.body["receipt"]["protocol_evidence"]["security_level"], "authPriv"
                )
                self.assertEqual(changed.status, 200, str(changed.body))
                self.assertEqual(changed.body["receipt"]["varbinds"][0]["value"]["value"], 2)
                self.assertEqual(changed.body["receipt"]["protocol_evidence"]["version"], "v3")
                serialized = str(read.body) + str(changed.body)
                self.assertNotIn(auth_passphrase, serialized)
                self.assertNotIn(privacy_passphrase, serialized)
            finally:
                await asyncio.to_thread(runtime.close)
                await agent.close()
                credentials.auth_passphrase.clear()
                credentials.privacy_passphrase.clear()
                agent_salts.close()

    async def test_runtime_reads_and_safely_sets_real_loopback_agent(self) -> None:
        writable_oid = parse_oid("1.3.6.1.4.1.55555.1.0")
        community = "private-workbench-test"
        agent = await SnmpMockAgent.start(
            {writable_oid: integer_value(1)},
            community=community.encode(),
            writable_oids=(writable_oid,),
        )
        self.addAsyncCleanup(agent.close)

        with tempfile.TemporaryDirectory() as directory:
            runtime = WorkbenchRuntime(
                WorkbenchRuntimeConfig(
                    Path(directory),
                    Path(__file__).parents[1]
                    / "docs"
                    / "requirements"
                    / "build-capability-manifest.json",
                )
            )
            try:
                client = runtime.client()

                async def request(method: str, path: str, **kwargs):
                    return await asyncio.to_thread(client.request, method, path, **kwargs)

                project = (
                    await request(
                        "POST",
                        "/v1/projects",
                        payload={"name": "SNMP Lab", "owner": "local", "timezone": "Asia/Seoul"},
                        mutation=True,
                    )
                ).body["project"]
                credential = (
                    await request(
                        "POST",
                        "/v1/credentials",
                        payload={
                            "kind": "SNMP_COMMUNITY",
                            "label": "loopback-agent",
                            "community": community,
                        },
                        mutation=True,
                    )
                ).body["credential"]
                device = (
                    await request(
                        "POST",
                        f"/v1/projects/{project['id']}/devices",
                        payload={"name": "mock-snmp", "mgmt_host": "127.0.0.1"},
                        mutation=True,
                    )
                ).body["device"]
                host, port = agent.local_address
                endpoint = (
                    await request(
                        "POST",
                        f"/v1/devices/{device['id']}/endpoints",
                        payload={
                            "protocol": "snmp",
                            "role": "management",
                            "host": host,
                            "port": port,
                            "transport": "udp",
                            "address_family": "ipv4",
                            "timeout_ms": 2000,
                            "trust_policy": {"version": "v2c", "scope": "loopback-lab"},
                            "credential_ref_id": credential["credential_id"],
                        },
                        mutation=True,
                    )
                ).body["endpoint"]

                read = await request(
                    "POST",
                    "/v1/snmp/read",
                    payload={
                        "endpoint_id": endpoint["id"],
                        "operation": "GET",
                        "oids": "1.3.6.1.4.1.55555.1.0",
                        "max_repetitions": 10,
                    },
                    mutation=True,
                )
                preflight = await request(
                    "POST",
                    "/v1/snmp/set-preflight",
                    payload={
                        "endpoint_id": endpoint["id"],
                        "oid": "1.3.6.1.4.1.55555.1.0",
                        "value_type": "INTEGER",
                        "value": "2",
                    },
                    mutation=True,
                )
                approval = preflight.body["preflight"]
                changed = await request(
                    "POST",
                    "/v1/snmp/set",
                    payload={
                        "endpoint_id": endpoint["id"],
                        "oid": "1.3.6.1.4.1.55555.1.0",
                        "value_type": "INTEGER",
                        "value": "2",
                        "approval_binding_hash": approval["approval_binding_hash"],
                        "approval_expires_at_ns": approval["approval_expires_at_ns"],
                        "lab_opt_in": True,
                    },
                    mutation=True,
                )
                receipt = changed.body["receipt"]
                evidence = await request(
                    "GET", f"/v1/snmp/receipts/{receipt['receipt_id']}/evidence"
                )
                inventory_page = await request(
                    "GET", f"/v1/projects/{project['id']}/inventory?limit=200"
                )
                status_refresh = await request(
                    "POST",
                    "/v1/nms/status/refresh",
                    payload={"project_id": project["id"], "stale_after_seconds": 300},
                    mutation=True,
                )
                nms_status = await request(
                    "GET", f"/v1/projects/{project['id']}/status"
                )
                nms_timeline = await request(
                    "GET", f"/v1/projects/{project['id']}/timeline?limit=200"
                )

                self.assertEqual(read.status, 200)
                self.assertEqual(read.body["receipt"]["varbinds"][0]["value"]["value"], 1)
                self.assertEqual(receipt["status"], "PASSED")
                self.assertEqual(receipt["protocol_evidence"]["outcome"], "APPLIED")
                self.assertEqual(receipt["varbinds"][0]["value"]["value"], 2)
                self.assertEqual(
                    evidence.body["evidence"]["request"]["plan_hash"], approval["plan_hash"]
                )
                self.assertEqual(inventory_page.status, 200)
                self.assertEqual(inventory_page.body["items"][0]["id"], device["id"])
                self.assertEqual(status_refresh.body["refresh"]["sample_count"], 1)
                self.assertEqual(
                    nms_status.body["status"]["views"][0]["source_id"],
                    "workbench.snmp.receipt",
                )
                self.assertEqual(
                    nms_status.body["status"]["views"][0]["normalized_value"], "1"
                )
                self.assertEqual(nms_timeline.body["total_matched_events"], 3)
                self.assertNotIn(community, str(read.body) + str(receipt) + str(evidence.body))
            finally:
                await asyncio.to_thread(runtime.close)


class WorkbenchSyslogLoopbackTests(unittest.TestCase):
    def test_runtime_collects_generates_and_semantically_replays_udp_events(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            runtime = WorkbenchRuntime(
                WorkbenchRuntimeConfig(
                    Path(directory),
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
                    payload={"name": "Syslog Lab", "owner": "local", "timezone": "Asia/Seoul"},
                    mutation=True,
                ).body["project"]
                device = client.request(
                    "POST",
                    f"/v1/projects/{project['id']}/devices",
                    payload={"name": "syslog-source", "mgmt_host": "127.0.0.1"},
                    mutation=True,
                ).body["device"]
                listener = client.request(
                    "POST",
                    "/v1/syslog/listeners/start",
                    payload={
                        "project_id": project["id"],
                        "transport": "udp",
                        "port": 0,
                        "framing": "octet-counting",
                    },
                    mutation=True,
                ).body["listener"]
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                    sender.sendto(
                        b"<131>1 2026-08-06T00:00:00Z syslog-source linkd 1 LINK_DOWN - "
                        b"interface down",
                        ("127.0.0.1", listener["port"]),
                    )
                generated = client.request(
                    "POST",
                    "/v1/syslog/generate",
                    payload={
                        "listener_id": listener["listener_id"],
                        "replay_mode": "generate",
                        "source_event_id": "",
                        "count": 3,
                        "rate_per_second": 100,
                        "seed": 42,
                        "malformed_fixture": "",
                        "malformed_every": None,
                        "lab_opt_in": True,
                    },
                    mutation=True,
                ).body["receipt"]
                events = self._wait_for_events(client, project["id"], expected=4)
                replayed = client.request(
                    "POST",
                    "/v1/syslog/generate",
                    payload={
                        "listener_id": listener["listener_id"],
                        "replay_mode": "semantic-regenerate",
                        "source_event_id": events[0]["event_id"],
                        "count": 1,
                        "rate_per_second": 10,
                        "seed": 43,
                        "malformed_fixture": "",
                        "malformed_every": None,
                        "lab_opt_in": True,
                    },
                    mutation=True,
                ).body["receipt"]
                all_events = self._wait_for_events(client, project["id"], expected=5)
                alarm_sync = client.request(
                    "POST",
                    "/v1/nms/alarms/sync",
                    payload={"project_id": project["id"], "limit": 200},
                    mutation=True,
                ).body["sync"]
                alarms = client.request(
                    "GET", f"/v1/projects/{project['id']}/alarms?limit=200"
                ).body
                timeline = client.request(
                    "GET", f"/v1/projects/{project['id']}/timeline?limit=200"
                ).body
                evidence = client.request(
                    "GET", f"/v1/syslog/receipts/{replayed['receipt_id']}/evidence"
                ).body["evidence"]
                stopped = client.request(
                    "POST",
                    f"/v1/syslog/listeners/{listener['listener_id']}/stop",
                    payload={},
                    mutation=True,
                ).body["listener"]

                self.assertEqual(generated["status"], "PASSED")
                self.assertEqual(replayed["operation"], "SEMANTIC_REPLAY")
                self.assertEqual(len(all_events), 5)
                self.assertGreaterEqual(alarm_sync["matched_event_count"], 1)
                self.assertGreaterEqual(alarms["total_matched_alarms"], 1)
                self.assertEqual(alarms["items"][0]["device_id"], device["id"])
                self.assertTrue(alarms["items"][0]["raw_links"])
                self.assertGreaterEqual(timeline["total_matched_events"], 1)
                serialized_nms = str((alarms, timeline)).lower()
                self.assertNotIn("assign", serialized_nms)
                self.assertNotIn("topology", serialized_nms)
                self.assertEqual(evidence["request"]["source_event_id"], events[0]["event_id"])
                self.assertEqual(stopped["state"], "STOPPED")
                self.assertEqual(
                    client.request("GET", f"/v1/syslog/listeners?project_id={project['id']}").body[
                        "items"
                    ],
                    [],
                )
            finally:
                runtime.close()

    @staticmethod
    def _wait_for_events(client, project_id: str, *, expected: int) -> list[dict[str, object]]:
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            items = client.request(
                "GET", f"/v1/syslog/events?project_id={project_id}&limit=100"
            ).body["items"]
            if len(items) >= expected:
                return items
            time.sleep(0.02)
        raise AssertionError(f"expected {expected} Syslog events")


def _cli_scenario(scenario_id: str, protocol: CliMockProtocol) -> CliMockScenario:
    return CliMockScenario(
        scenario_id=scenario_id,
        protocol=protocol,
        bind_host="127.0.0.1",
        bind_port=0,
        encoding="utf-8",
        banner="fixture-banner\r\n",
        prompt="mock> ",
        username_prompt="Username: ",
        password_prompt="Password: ",
        command_rules=(CliMockCommandRule(command="show ok", response="ok-response"),),
    )


if __name__ == "__main__":
    unittest.main()
