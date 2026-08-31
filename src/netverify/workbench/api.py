"""Product Local API routes for the interactive network workbench."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

from netverify.api import ApiProblem, ApiResponse, LocalApiApplication

from .analytics_service import AnalyticsWorkbenchService
from .cli_service import CliWorkbenchService
from .credential_service import CredentialWorkbenchService
from .file_transfer_service import FileTransferWorkbenchService
from .flow_service import FlowWorkbenchService
from .netconf_service import NetconfWorkbenchService, WorkbenchServiceError
from .nms_service import NmsWorkbenchService
from .ntp_service import NtpWorkbenchService
from .performance_service import PerformanceWorkbenchService
from .radius_service import RadiusWorkbenchService
from .scenario_service import ScenarioWorkbenchService
from .snmp_service import SnmpWorkbenchService
from .syslog_service import SyslogWorkbenchService
from .tacacs_service import TacacsWorkbenchService
from .windows_preflight_service import WindowsPreflightWorkbenchService


class WorkbenchApiApplication(LocalApiApplication):
    """Extend the durable Local API with executable workbench operations."""

    def __init__(
        self,
        *,
        analytics: AnalyticsWorkbenchService,
        cli: CliWorkbenchService,
        credentials: CredentialWorkbenchService,
        file_transfer: FileTransferWorkbenchService,
        flow: FlowWorkbenchService,
        netconf: NetconfWorkbenchService,
        nms: NmsWorkbenchService,
        ntp: NtpWorkbenchService,
        performance: PerformanceWorkbenchService,
        radius: RadiusWorkbenchService,
        scenario: ScenarioWorkbenchService,
        tacacs: TacacsWorkbenchService,
        snmp: SnmpWorkbenchService,
        syslog: SyslogWorkbenchService,
        windows_preflight: WindowsPreflightWorkbenchService,
        capability_manifest: Mapping[str, object],
        **kwargs: object,
    ) -> None:
        super().__init__(**kwargs)
        if not isinstance(analytics, AnalyticsWorkbenchService):
            raise TypeError("analytics must be AnalyticsWorkbenchService")
        if not isinstance(cli, CliWorkbenchService):
            raise TypeError("cli must be CliWorkbenchService")
        if not isinstance(credentials, CredentialWorkbenchService):
            raise TypeError("credentials must be CredentialWorkbenchService")
        if not isinstance(file_transfer, FileTransferWorkbenchService):
            raise TypeError("file_transfer must be FileTransferWorkbenchService")
        if not isinstance(flow, FlowWorkbenchService):
            raise TypeError("flow must be FlowWorkbenchService")
        if not isinstance(netconf, NetconfWorkbenchService):
            raise TypeError("netconf must be NetconfWorkbenchService")
        if not isinstance(nms, NmsWorkbenchService):
            raise TypeError("nms must be NmsWorkbenchService")
        if not isinstance(ntp, NtpWorkbenchService):
            raise TypeError("ntp must be NtpWorkbenchService")
        if not isinstance(performance, PerformanceWorkbenchService):
            raise TypeError("performance must be PerformanceWorkbenchService")
        if not isinstance(radius, RadiusWorkbenchService):
            raise TypeError("radius must be RadiusWorkbenchService")
        if not isinstance(scenario, ScenarioWorkbenchService):
            raise TypeError("scenario must be ScenarioWorkbenchService")
        if not isinstance(tacacs, TacacsWorkbenchService):
            raise TypeError("tacacs must be TacacsWorkbenchService")
        if not isinstance(snmp, SnmpWorkbenchService):
            raise TypeError("snmp must be SnmpWorkbenchService")
        if not isinstance(syslog, SyslogWorkbenchService):
            raise TypeError("syslog must be SyslogWorkbenchService")
        if not isinstance(windows_preflight, WindowsPreflightWorkbenchService):
            raise TypeError("windows_preflight must be WindowsPreflightWorkbenchService")
        self._analytics = analytics
        self._cli = cli
        self._credentials = credentials
        self._file_transfer = file_transfer
        self._flow = flow
        self._netconf = netconf
        self._nms = nms
        self._ntp = ntp
        self._performance = performance
        self._radius = radius
        self._scenario = scenario
        self._tacacs = tacacs
        self._snmp = snmp
        self._syslog = syslog
        self._windows_preflight = windows_preflight
        self._capability_manifest = dict(capability_manifest)

    def _dispatch(
        self,
        *,
        method: str,
        path: str,
        query: Mapping[str, list[str]],
        headers: Mapping[str, str],
        body: bytes,
    ) -> tuple[ApiResponse, bool]:
        segments = [segment for segment in path.split("/") if segment]
        if segments == ["v1", "performance", "profiles"] and method == "GET":
            return self._call(
                lambda: ApiResponse(200, {"items": self._performance.catalog()})
            )
        if segments == ["v1", "performance", "template"] and method == "GET":
            profile_id = _query_value(query, "profile_id")
            return self._call(
                lambda: ApiResponse(
                    200, {"template": self._performance.template(profile_id)}
                )
            )
        if segments == ["v1", "performance", "evaluations"] and method == "POST":
            return self._idempotent(
                method,
                path,
                headers,
                body,
                lambda payload: self._service_response(
                    200,
                    "evaluation",
                    lambda: self._performance.evaluate(payload),
                ),
            )
        if segments == ["v1", "windows", "preflights"] and method == "POST":
            return self._idempotent(
                method,
                path,
                headers,
                body,
                lambda payload: self._service_response(
                    200,
                    "preflight",
                    lambda: self._windows_preflight.run(payload),
                ),
            )
        if segments == ["v1", "scenario-actions"] and method == "GET":
            return self._call(
                lambda: ApiResponse(200, {"items": self._scenario.action_catalog()})
            )
        if segments == ["v1", "exports"] and method == "POST":
            return self._idempotent(
                method,
                path,
                headers,
                body,
                self._create_evidence_export,
            )
        if len(segments) == 3 and segments[:2] == ["v1", "exports"] and method == "GET":
            return self._call(
                lambda: ApiResponse(
                    200, {"job": self._scenario.get_export(segments[2])}
                )
            )
        if (
            len(segments) == 4
            and segments[:2] == ["v1", "exports"]
            and segments[3] == "content"
            and method == "GET"
        ):
            return self._call(lambda: self._download_evidence_export(segments[2]))
        if segments == ["v1", "scenario-versions"] and method == "GET":
            project_id = _query_value(query, "project_id")
            return self._call(
                lambda: ApiResponse(
                    200, {"items": self._scenario.list_versions(project_id)}
                )
            )
        if segments == ["v1", "portability", "import-preflights"] and method == "POST":
            return self._idempotent(
                method, path, headers, body, self._start_portability_preflight
            )
        if segments == ["v1", "portability", "imports"] and method == "POST":
            return self._idempotent(
                method, path, headers, body, self._start_portability_import
            )
        if (
            len(segments) == 4
            and segments[:3] == ["v1", "portability", "jobs"]
            and method == "GET"
        ):
            return self._call(
                lambda: ApiResponse(
                    200, {"job": self._analytics.portability_job_status(segments[3])}
                )
            )
        if segments == ["v1", "scenarios:validate"] and method == "POST":
            return self._idempotent(
                method,
                path,
                headers,
                body,
                lambda payload: self._service_response(
                    200,
                    "validation",
                    lambda: self._scenario.validate(_source(payload, "source")),
                ),
            )
        if segments in (["v1", "preflight"], ["v1", "scenarios:preflight"]) and method == "POST":
            return self._idempotent(
                method,
                path,
                headers,
                body,
                self._preflight_scenario,
            )
        if len(segments) == 3 and segments[:2] == ["v1", "scenario-preflights"]:
            preflight_id, separator, action = segments[2].rpartition(":")
            if separator and action in {"approve", "run", "start"} and method == "POST":
                return self._idempotent(
                    method,
                    path,
                    headers,
                    body,
                    lambda payload: self._scenario_preflight_action(
                        preflight_id, action, payload
                    ),
                )
        if len(segments) == 3 and segments[:2] == ["v1", "runs"]:
            run_id, separator, action = segments[2].rpartition(":")
            if separator and action == "cancel" and method == "POST":
                return self._idempotent(
                    method,
                    path,
                    headers,
                    body,
                    lambda payload: self._service_response(
                        200,
                        "run",
                        lambda: self._scenario.request_cancel(
                            run_id,
                            expected_state_version=_integer(
                                payload.get("expected_state_version"),
                                "expected_state_version",
                            ),
                            reason_code=str(
                                payload.get("reason_code", "GUI_CANCEL_REQUESTED")
                            ),
                        ),
                    ),
                )
        if (
            len(segments) == 4
            and segments[:2] == ["v1", "runs"]
            and segments[3] == "evidence-verification"
            and method == "GET"
        ):
            return self._call(
                lambda: ApiResponse(
                    200, self._scenario.verify_evidence(segments[2])
                )
            )
        if segments == ["v1", "runs"] and method == "POST":
            return self._idempotent(
                method,
                path,
                headers,
                body,
                self._run_scenario_source,
            )
        if segments == ["v1", "health"] and method == "GET":
            return (
                ApiResponse(
                    200,
                    {
                        "status": "ready",
                        "runtime": "embedded-local",
                        "storage": "ready",
                        "cli": "ready",
                        "file_transfer": "ready",
                        "flow": "ready",
                        "snmp": "ready",
                        "syslog": "ready",
                        "netconf": "ready",
                        "nms": "ready",
                        "ntp": "ready",
                        "radius": "ready",
                        "scenario": "ready",
                        "tacacs": "ready",
                    },
                ),
                False,
            )
        if segments == ["v1", "capabilities"] and method == "GET":
            return ApiResponse(200, {"manifest": self._capability_manifest}), False
        if segments == ["v1", "nms", "status", "refresh"] and method == "POST":
            return self._idempotent(method, path, headers, body, self._refresh_nms_status)
        if segments == ["v1", "nms", "alarms", "sync"] and method == "POST":
            return self._idempotent(method, path, headers, body, self._sync_nms_alarms)
        if segments == ["v1", "credentials"] and method == "GET":
            return self._call(
                lambda: ApiResponse(200, {"items": self._credentials.list_credentials()})
            )
        if segments == ["v1", "credentials"] and method == "POST":
            return self._idempotent(method, path, headers, body, self._create_credential)
        if len(segments) == 3 and segments[:2] == ["v1", "credentials"]:
            credential_id, separator, action = segments[2].rpartition(":")
            if separator and action in {"rotate", "delete"} and method == "POST":
                return self._idempotent(
                    method,
                    path,
                    headers,
                    body,
                    lambda payload: (
                        self._rotate_credential(credential_id, payload)
                        if action == "rotate"
                        else self._delete_credential(credential_id, payload)
                    ),
                )
        if segments == ["v1", "credential-audits"] and method == "GET":
            limit = _query_integer(query, "limit", default=200)
            return self._call(
                lambda: ApiResponse(
                    200,
                    {"items": self._credentials.list_access_audits(limit=limit)},
                )
            )
        if segments == ["v1", "file-transfer", "servers"] and method == "GET":
            project_id = _query_value(query, "project_id")
            return self._call(
                lambda: ApiResponse(200, {"items": self._file_transfer.list_servers(project_id)})
            )
        if segments == ["v1", "file-transfer", "servers", "start"] and method == "POST":
            return self._idempotent(method, path, headers, body, self._start_file_server)
        if segments == ["v1", "file-transfer", "sftp", "targets"] and method == "GET":
            project_id = _query_value(query, "project_id")
            return self._call(
                lambda: ApiResponse(
                    200, {"items": self._file_transfer.list_sftp_targets(project_id)}
                )
            )
        if segments == ["v1", "file-transfer", "sftp", "sessions"] and method == "GET":
            project_id = _query_value(query, "project_id")
            return self._call(
                lambda: ApiResponse(
                    200, {"items": self._file_transfer.list_sftp_sessions(project_id)}
                )
            )
        if segments == ["v1", "file-transfer", "sftp", "connect"] and method == "POST":
            return self._idempotent(method, path, headers, body, self._connect_sftp)
        if len(segments) == 6 and segments[:4] == [
            "v1",
            "file-transfer",
            "sftp",
            "sessions",
        ]:
            session_id, action = segments[4], segments[5]
            if action == "entries" and method == "GET":
                remote_path = _query_value(query, "path")
                return self._call(
                    lambda: ApiResponse(
                        200,
                        {
                            "directory": self._file_transfer.browse_sftp(
                                session_id=session_id, path=remote_path
                            )
                        },
                    )
                )
            if action == "disconnect" and method == "POST":
                return self._idempotent(
                    method,
                    path,
                    headers,
                    body,
                    lambda _payload: self._service_response(
                        200,
                        "session",
                        lambda: self._file_transfer.disconnect_sftp(session_id),
                    ),
                )
            if action == "upload" and method == "POST":
                return self._idempotent(
                    method,
                    path,
                    headers,
                    body,
                    lambda payload: self._upload_sftp(session_id, payload),
                )
            if action == "download" and method == "POST":
                return self._idempotent(
                    method,
                    path,
                    headers,
                    body,
                    lambda payload: self._download_sftp(session_id, payload),
                )
            if action == "directories" and method == "POST":
                return self._idempotent(
                    method,
                    path,
                    headers,
                    body,
                    lambda payload: self._create_sftp_directory(session_id, payload),
                )
        if (
            len(segments) == 5
            and segments[:3] == ["v1", "file-transfer", "servers"]
            and segments[4] == "stop"
            and method == "POST"
        ):
            return self._idempotent(
                method,
                path,
                headers,
                body,
                lambda _payload: self._service_response(
                    200, "server", lambda: self._file_transfer.stop_server(segments[3])
                ),
            )
        if segments == ["v1", "file-transfer", "execute"] and method == "POST":
            return self._idempotent(method, path, headers, body, self._execute_file_transfer)
        if segments == ["v1", "file-transfer", "receipts"] and method == "GET":
            project_id = _optional_query_value(query, "project_id")
            return self._call(
                lambda: ApiResponse(200, {"items": self._file_transfer.list_receipts(project_id)})
            )
        if segments == ["v1", "flow", "collectors"] and method == "GET":
            project_id = _query_value(query, "project_id")
            return self._call(
                lambda: ApiResponse(200, {"items": self._flow.list_collectors(project_id)})
            )
        if segments == ["v1", "flow", "collectors", "start"] and method == "POST":
            return self._idempotent(method, path, headers, body, self._start_flow_collector)
        if (
            len(segments) == 5
            and segments[:3] == ["v1", "flow", "collectors"]
            and segments[4] == "stop"
            and method == "POST"
        ):
            return self._idempotent(
                method,
                path,
                headers,
                body,
                lambda _payload: self._service_response(
                    200, "collector", lambda: self._flow.stop_collector(segments[3])
                ),
            )
        if segments == ["v1", "flow", "observations"] and method == "GET":
            project_id = _query_value(query, "project_id")
            after_id = _optional_query_value(query, "after_id")
            limit = _query_integer(query, "limit", default=200)
            return self._call(
                lambda: ApiResponse(
                    200,
                    {
                        "items": self._flow.list_observations(
                            project_id=project_id,
                            after_id=after_id,
                            limit=limit,
                        )
                    },
                )
            )
        if segments == ["v1", "flow", "observations", "clear"] and method == "POST":
            return self._idempotent(
                method,
                path,
                headers,
                body,
                lambda payload: self._service_response(
                    200,
                    "result",
                    lambda: self._flow.clear_observations(_text(payload, "project_id")),
                ),
            )
        if segments == ["v1", "flow", "generate"] and method == "POST":
            return self._idempotent(method, path, headers, body, self._generate_flow)
        if segments == ["v1", "flow", "pcap-analyses"] and method == "POST":
            return self._idempotent(method, path, headers, body, self._analyze_flow_pcapng)
        if (
            len(segments) == 4
            and segments[:3] == ["v1", "flow", "pcap-analyses"]
            and method == "GET"
        ):
            return self._call(
                lambda: ApiResponse(
                    200, {"analysis": self._flow.get_pcap_analysis(segments[3])}
                )
            )
        if (
            len(segments) == 5
            and segments[:3] == ["v1", "flow", "pcap-analyses"]
            and segments[4] in {"packets", "records"}
            and method == "GET"
        ):
            offset = _query_integer(query, "offset", default=0)
            limit = _query_integer(query, "limit", default=200)
            return self._call(
                lambda: ApiResponse(
                    200,
                    {
                        "page": (
                            self._flow.list_pcap_packets(
                                analysis_id=segments[3], offset=offset, limit=limit
                            )
                            if segments[4] == "packets"
                            else self._flow.list_pcap_records(
                                analysis_id=segments[3], offset=offset, limit=limit
                            )
                        )
                    },
                )
            )
        if segments == ["v1", "flow", "receipts"] and method == "GET":
            project_id = _optional_query_value(query, "project_id")
            return self._call(
                lambda: ApiResponse(200, {"items": self._flow.list_receipts(project_id)})
            )
        if (
            len(segments) == 5
            and segments[:3] == ["v1", "flow", "receipts"]
            and segments[4] == "evidence"
            and method == "GET"
        ):
            return self._call(
                lambda: ApiResponse(200, {"evidence": self._flow.receipt_evidence(segments[3])})
            )
        if segments == ["v1", "ntp", "responders"] and method == "GET":
            project_id = _query_value(query, "project_id")
            return self._call(
                lambda: ApiResponse(200, {"items": self._ntp.list_responders(project_id)})
            )
        if segments == ["v1", "ntp", "responders", "start"] and method == "POST":
            return self._idempotent(method, path, headers, body, self._start_ntp_responder)
        if (
            len(segments) == 5
            and segments[:3] == ["v1", "ntp", "responders"]
            and segments[4] == "stop"
            and method == "POST"
        ):
            return self._idempotent(
                method,
                path,
                headers,
                body,
                lambda _payload: self._service_response(
                    200, "responder", lambda: self._ntp.stop_responder(segments[3])
                ),
            )
        if segments == ["v1", "ntp", "query"] and method == "POST":
            return self._idempotent(method, path, headers, body, self._query_ntp)
        if segments == ["v1", "ntp", "receipts"] and method == "GET":
            project_id = _optional_query_value(query, "project_id")
            return self._call(
                lambda: ApiResponse(200, {"items": self._ntp.list_receipts(project_id)})
            )
        if (
            len(segments) == 5
            and segments[:3] == ["v1", "ntp", "receipts"]
            and segments[4] == "evidence"
            and method == "GET"
        ):
            return self._call(
                lambda: ApiResponse(200, {"evidence": self._ntp.receipt_evidence(segments[3])})
            )
        if segments == ["v1", "radius", "servers"] and method == "GET":
            project_id = _query_value(query, "project_id")
            return self._call(
                lambda: ApiResponse(200, {"items": self._radius.list_servers(project_id)})
            )
        if segments == ["v1", "radius", "servers", "start"] and method == "POST":
            return self._idempotent(method, path, headers, body, self._start_radius_server)
        if (
            len(segments) == 5
            and segments[:3] == ["v1", "radius", "servers"]
            and segments[4] == "stop"
            and method == "POST"
        ):
            return self._idempotent(
                method,
                path,
                headers,
                body,
                lambda _payload: self._service_response(
                    200, "server", lambda: self._radius.stop_server(segments[3])
                ),
            )
        if segments == ["v1", "radius", "peers"] and method == "GET":
            project_id = _query_value(query, "project_id")
            return self._call(
                lambda: ApiResponse(200, {"items": self._radius.list_peers(project_id)})
            )
        if segments == ["v1", "radius", "peers", "start"] and method == "POST":
            return self._idempotent(method, path, headers, body, self._start_radius_peer)
        if (
            len(segments) == 5
            and segments[:3] == ["v1", "radius", "peers"]
            and segments[4] == "stop"
            and method == "POST"
        ):
            return self._idempotent(
                method,
                path,
                headers,
                body,
                lambda _payload: self._service_response(
                    200, "peer", lambda: self._radius.stop_peer(segments[3])
                ),
            )
        if segments == ["v1", "radius", "nas", "run"] and method == "POST":
            return self._idempotent(method, path, headers, body, self._run_radius_nas)
        if segments == ["v1", "radius", "coa", "run"] and method == "POST":
            return self._idempotent(method, path, headers, body, self._run_radius_coa)
        if segments == ["v1", "radius", "receipts"] and method == "GET":
            project_id = _optional_query_value(query, "project_id")
            return self._call(
                lambda: ApiResponse(200, {"items": self._radius.list_receipts(project_id)})
            )
        if (
            len(segments) == 5
            and segments[:3] == ["v1", "radius", "receipts"]
            and segments[4] == "evidence"
            and method == "GET"
        ):
            return self._call(
                lambda: ApiResponse(
                    200, {"evidence": self._radius.receipt_evidence(segments[3])}
                )
            )
        if segments == ["v1", "tacacs", "servers"] and method == "GET":
            project_id = _query_value(query, "project_id")
            return self._call(
                lambda: ApiResponse(200, {"items": self._tacacs.list_servers(project_id)})
            )
        if segments == ["v1", "tacacs", "servers", "start"] and method == "POST":
            return self._idempotent(method, path, headers, body, self._start_tacacs_server)
        if (
            len(segments) == 5
            and segments[:3] == ["v1", "tacacs", "servers"]
            and segments[4] == "stop"
            and method == "POST"
        ):
            return self._idempotent(
                method,
                path,
                headers,
                body,
                lambda _payload: self._service_response(
                    200, "server", lambda: self._tacacs.stop_server(segments[3])
                ),
            )
        if segments == ["v1", "tacacs", "generator", "run"] and method == "POST":
            return self._idempotent(method, path, headers, body, self._run_tacacs_generator)
        if segments == ["v1", "tacacs", "receipts"] and method == "GET":
            project_id = _optional_query_value(query, "project_id")
            return self._call(
                lambda: ApiResponse(200, {"items": self._tacacs.list_receipts(project_id)})
            )
        if (
            len(segments) == 5
            and segments[:3] == ["v1", "tacacs", "receipts"]
            and segments[4] == "evidence"
            and method == "GET"
        ):
            return self._call(
                lambda: ApiResponse(
                    200, {"evidence": self._tacacs.receipt_evidence(segments[3])}
                )
            )
        if (
            len(segments) == 5
            and segments[:3] == ["v1", "file-transfer", "receipts"]
            and segments[4] == "evidence"
            and method == "GET"
        ):
            return self._call(
                lambda: ApiResponse(
                    200, {"evidence": self._file_transfer.receipt_evidence(segments[3])}
                )
            )
        if segments == ["v1", "cli", "targets"] and method == "GET":
            project_id = _query_value(query, "project_id")
            return self._call(
                lambda: ApiResponse(200, {"items": self._cli.list_targets(project_id)})
            )
        if segments == ["v1", "cli", "host-key-observation"] and method == "POST":
            return self._idempotent(method, path, headers, body, self._observe_cli_host_key)
        if segments == ["v1", "analytics", "imports"] and method == "POST":
            return self._idempotent(method, path, headers, body, self._import_analytics_jsonl)
        if segments == ["v1", "analytics", "sync"] and method == "POST":
            return self._idempotent(method, path, headers, body, self._sync_analytics)
        if segments == ["v1", "analytics", "sync-status"] and method == "GET":
            project_id = _query_value(query, "project_id")
            return self._call(
                lambda: ApiResponse(
                    200, {"status": self._analytics.sync_status(project_id=project_id)}
                )
            )
        if segments == ["v1", "analytics", "query"] and method == "POST":
            return self._idempotent(method, path, headers, body, self._query_analytics)
        if segments == ["v1", "analytics", "retention", "preflight"] and method == "POST":
            return self._idempotent(
                method, path, headers, body, self._preflight_analytics_retention
            )
        if segments == ["v1", "analytics", "retention", "execute"] and method == "POST":
            return self._idempotent(
                method, path, headers, body, self._execute_analytics_retention
            )
        if segments == ["v1", "analytics", "backups"] and method == "POST":
            return self._idempotent(
                method, path, headers, body, self._start_analytics_backup
            )
        if (
            len(segments) == 4
            and segments[:3] == ["v1", "analytics", "backups"]
            and method == "GET"
        ):
            return self._call(
                lambda: ApiResponse(
                    200, {"job": self._analytics.closed_backup_status(segments[3])}
                )
            )
        if segments == ["v1", "cli", "jump-preflight"] and method == "POST":
            return self._idempotent(method, path, headers, body, self._preflight_cli_jump)
        if segments == ["v1", "cli", "execute"] and method == "POST":
            return self._idempotent(method, path, headers, body, self._execute_cli)
        if segments == ["v1", "cli", "receipts"] and method == "GET":
            project_id = _optional_query_value(query, "project_id")
            return self._call(
                lambda: ApiResponse(200, {"items": self._cli.list_receipts(project_id)})
            )
        if (
            len(segments) == 5
            and segments[:3] == ["v1", "cli", "receipts"]
            and segments[4] == "evidence"
            and method == "GET"
        ):
            return self._call(
                lambda: ApiResponse(200, {"evidence": self._cli.receipt_evidence(segments[3])})
            )
        if segments == ["v1", "snmp", "targets"] and method == "GET":
            project_id = _query_value(query, "project_id")
            return self._call(
                lambda: ApiResponse(200, {"items": self._snmp.list_targets(project_id)})
            )
        if segments == ["v1", "snmp", "mib-imports"] and method == "GET":
            project_id = _query_value(query, "project_id")
            return self._call(
                lambda: ApiResponse(
                    200, {"items": self._snmp.list_mib_imports(project_id)}
                )
            )
        if segments == ["v1", "snmp", "mib-imports", "preflight"] and method == "POST":
            return self._idempotent(method, path, headers, body, self._preflight_snmp_mib_import)
        if segments == ["v1", "snmp", "mib-imports"] and method == "POST":
            return self._idempotent(method, path, headers, body, self._import_snmp_mib)
        if segments == ["v1", "snmp", "agents"] and method == "GET":
            project_id = _query_value(query, "project_id")
            return self._call(
                lambda: ApiResponse(200, {"items": self._snmp.list_agents(project_id)})
            )
        if segments == ["v1", "snmp", "agents", "start"] and method == "POST":
            return self._idempotent(method, path, headers, body, self._start_snmp_agent)
        if (
            len(segments) == 5
            and segments[:3] == ["v1", "snmp", "agents"]
            and segments[4] == "stop"
            and method == "POST"
        ):
            return self._idempotent(
                method,
                path,
                headers,
                body,
                lambda _payload: self._service_response(
                    200, "agent", lambda: self._snmp.stop_agent(segments[3])
                ),
            )
        if segments == ["v1", "snmp", "read"] and method == "POST":
            return self._idempotent(method, path, headers, body, self._execute_snmp_read)
        if segments == ["v1", "snmp", "set-preflight"] and method == "POST":
            return self._idempotent(method, path, headers, body, self._preflight_snmp_set)
        if segments == ["v1", "snmp", "set"] and method == "POST":
            return self._idempotent(method, path, headers, body, self._execute_snmp_set)
        if segments == ["v1", "snmp", "notification-receivers"] and method == "GET":
            project_id = _query_value(query, "project_id")
            return self._call(
                lambda: ApiResponse(
                    200,
                    {"items": self._snmp.list_notification_receivers(project_id)},
                )
            )
        if (
            segments == ["v1", "snmp", "notification-receivers", "start"]
            and method == "POST"
        ):
            return self._idempotent(
                method, path, headers, body, self._start_snmp_notification_receiver
            )
        if (
            len(segments) == 5
            and segments[:3] == ["v1", "snmp", "notification-receivers"]
            and segments[4] == "stop"
            and method == "POST"
        ):
            return self._idempotent(
                method,
                path,
                headers,
                body,
                lambda _payload: self._service_response(
                    200,
                    "receiver",
                    lambda: self._snmp.stop_notification_receiver(segments[3]),
                ),
            )
        if segments == ["v1", "snmp", "notifications"] and method == "GET":
            project_id = _query_value(query, "project_id")
            limit = _query_integer(query, "limit", default=100)
            return self._call(
                lambda: ApiResponse(
                    200,
                    {
                        "items": self._snmp.list_notifications(
                            project_id=project_id, limit=limit
                        )
                    },
                )
            )
        if segments == ["v1", "snmp", "notifications", "send"] and method == "POST":
            return self._idempotent(
                method, path, headers, body, self._send_snmp_notification
            )
        if segments == ["v1", "snmp", "receipts"] and method == "GET":
            project_id = _optional_query_value(query, "project_id")
            return self._call(
                lambda: ApiResponse(200, {"items": self._snmp.list_receipts(project_id)})
            )
        if (
            len(segments) == 5
            and segments[:3] == ["v1", "snmp", "receipts"]
            and segments[4] == "evidence"
            and method == "GET"
        ):
            return self._call(
                lambda: ApiResponse(200, {"evidence": self._snmp.receipt_evidence(segments[3])})
            )
        if segments == ["v1", "syslog", "listeners"] and method == "GET":
            project_id = _query_value(query, "project_id")
            return self._call(
                lambda: ApiResponse(200, {"items": self._syslog.list_listeners(project_id)})
            )
        if segments == ["v1", "syslog", "listeners", "start"] and method == "POST":
            return self._idempotent(method, path, headers, body, self._start_syslog_listener)
        if (
            len(segments) == 5
            and segments[:3] == ["v1", "syslog", "listeners"]
            and segments[4] == "stop"
            and method == "POST"
        ):
            return self._idempotent(
                method,
                path,
                headers,
                body,
                lambda _payload: self._service_response(
                    200,
                    "listener",
                    lambda: self._syslog.stop_listener(segments[3]),
                ),
            )
        if segments == ["v1", "syslog", "events"] and method == "GET":
            project_id = _query_value(query, "project_id")
            after_id = _optional_query_value(query, "after_id")
            limit = _query_integer(query, "limit", default=100)
            return self._call(
                lambda: ApiResponse(
                    200,
                    {
                        "items": self._syslog.list_events(
                            project_id=project_id,
                            after_id=after_id,
                            limit=limit,
                        )
                    },
                )
            )
        if segments == ["v1", "syslog", "generate"] and method == "POST":
            return self._idempotent(method, path, headers, body, self._generate_syslog)
        if segments == ["v1", "syslog", "receipts"] and method == "GET":
            project_id = _optional_query_value(query, "project_id")
            return self._call(
                lambda: ApiResponse(200, {"items": self._syslog.list_receipts(project_id)})
            )
        if (
            len(segments) == 5
            and segments[:3] == ["v1", "syslog", "receipts"]
            and segments[4] == "evidence"
            and method == "GET"
        ):
            return self._call(
                lambda: ApiResponse(200, {"evidence": self._syslog.receipt_evidence(segments[3])})
            )
        if segments == ["v1", "netconf", "targets"] and method == "GET":
            project_id = _query_value(query, "project_id")
            return self._call(
                lambda: ApiResponse(200, {"items": self._netconf.list_targets(project_id)})
            )
        if segments == ["v1", "netconf", "read"] and method == "POST":
            return self._idempotent(method, path, headers, body, self._execute_read)
        if segments == ["v1", "netconf", "yang-library"] and method == "POST":
            return self._idempotent(
                method, path, headers, body, self._execute_yang_library
            )
        if segments == ["v1", "netconf", "streams", "discover"] and method == "POST":
            return self._idempotent(
                method, path, headers, body, self._discover_netconf_streams
            )
        if segments == ["v1", "netconf", "subscriptions"] and method == "POST":
            return self._idempotent(
                method, path, headers, body, self._start_netconf_subscription
            )
        if segments == ["v1", "netconf", "subscriptions"] and method == "GET":
            project_id = _query_value(query, "project_id")
            return self._call(
                lambda: ApiResponse(
                    200, {"items": self._netconf.list_subscriptions(project_id)}
                )
            )
        if (
            len(segments) == 4
            and segments[:3] == ["v1", "netconf", "subscriptions"]
            and method == "DELETE"
        ):
            return self._call(
                lambda: self._service_response(
                    200,
                    "subscription",
                    lambda: self._netconf.stop_subscription(segments[3]),
                )
            )
        if segments == ["v1", "netconf", "notifications"] and method == "GET":
            project_id = _query_value(query, "project_id")
            limit_text = _optional_query_value(query, "limit") or "200"
            try:
                limit = int(limit_text)
            except ValueError as cause:
                raise ApiProblem(400, "REQUEST_INVALID", "limit must be an integer") from cause
            return self._call(
                lambda: ApiResponse(
                    200,
                    {
                        "items": self._netconf.list_notifications(
                            project_id=project_id, limit=limit
                        )
                    },
                )
            )
        if (
            len(segments) == 5
            and segments[:3] == ["v1", "netconf", "notifications"]
            and segments[4] == "evidence"
            and method == "GET"
        ):
            return self._call(
                lambda: ApiResponse(
                    200,
                    {"evidence": self._netconf.notification_evidence(segments[3])},
                )
            )
        if segments == ["v1", "netconf", "write-preflight"] and method == "POST":
            return self._idempotent(method, path, headers, body, self._preflight_write)
        if segments == ["v1", "netconf", "write"] and method == "POST":
            return self._idempotent(method, path, headers, body, self._execute_write)
        if segments == ["v1", "netconf", "receipts"] and method == "GET":
            project_id = _optional_query_value(query, "project_id")
            return self._call(
                lambda: ApiResponse(200, {"items": self._netconf.list_receipts(project_id)})
            )
        if (
            len(segments) == 5
            and segments[:3] == ["v1", "netconf", "receipts"]
            and segments[4] == "evidence"
            and method == "GET"
        ):
            return self._call(
                lambda: ApiResponse(200, {"evidence": self._netconf.receipt_evidence(segments[3])})
            )
        return super()._dispatch(
            method=method,
            path=path,
            query=query,
            headers=headers,
            body=body,
        )

    def _create_credential(self, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            201,
            "credential",
            lambda: self._credentials.create(payload),
        )

    def _rotate_credential(
        self,
        credential_id: str,
        payload: Mapping[str, Any],
    ) -> ApiResponse:
        return self._service_response(
            200,
            "credential",
            lambda: self._credentials.rotate(credential_id, payload),
        )

    def _delete_credential(
        self,
        credential_id: str,
        payload: Mapping[str, Any],
    ) -> ApiResponse:
        return self._service_response(
            200,
            "deletion",
            lambda: self._credentials.delete(
                credential_id,
                expected_version=_integer(
                    payload.get("expected_version"), "expected_version"
                ),
                confirmed=payload.get("confirmed") is True,
            ),
        )

    def _start_file_server(self, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            201,
            "server",
            lambda: self._file_transfer.start_server(
                project_id=_text(payload, "project_id"),
                protocol=_text(payload, "protocol"),
                bind_host=_optional_text(payload.get("bind_host", "127.0.0.1"), "bind_host"),
                root_path=_text(payload, "root_path"),
                port=_integer(payload.get("port", 0), "port"),
                credential_ref_id=_optional_text(
                    payload.get("credential_ref_id"), "credential_ref_id"
                ),
                allow_overwrite=payload.get("allow_overwrite") is True,
                passive_port_min=_integer(
                    payload.get("passive_port_min", 50000), "passive_port_min"
                ),
                passive_port_max=_integer(
                    payload.get("passive_port_max", 50100), "passive_port_max"
                ),
                lab_opt_in=payload.get("lab_opt_in") is True,
            ),
        )

    def _connect_sftp(self, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            201,
            "connection",
            lambda: self._file_transfer.connect_sftp(
                project_id=_text(payload, "project_id"),
                endpoint_id=_text(payload, "endpoint_id"),
            ),
        )

    def _upload_sftp(self, session_id: str, payload: Mapping[str, Any]) -> ApiResponse:
        paths = payload.get("local_paths")
        if not isinstance(paths, list) or not all(isinstance(item, str) for item in paths):
            raise ApiProblem(
                400, "SFTP_UPLOAD_SOURCE_INVALID", "local_paths must be a list of strings"
            )
        return self._service_response(
            200,
            "receipt",
            lambda: self._file_transfer.upload_sftp(
                session_id=session_id,
                local_paths=tuple(paths),
                remote_directory=_text(payload, "remote_directory"),
                allow_overwrite=payload.get("allow_overwrite") is True,
            ),
        )

    def _download_sftp(self, session_id: str, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            200,
            "receipt",
            lambda: self._file_transfer.download_sftp(
                session_id=session_id,
                remote_path=_text(payload, "remote_path"),
                local_path=_text(payload, "local_path"),
                allow_overwrite=payload.get("allow_overwrite") is True,
            ),
        )

    def _create_sftp_directory(
        self, session_id: str, payload: Mapping[str, Any]
    ) -> ApiResponse:
        return self._service_response(
            201,
            "receipt",
            lambda: self._file_transfer.create_sftp_directory(
                session_id=session_id,
                parent_path=_text(payload, "parent_path"),
                name=_text(payload, "name"),
            ),
        )

    def _start_flow_collector(self, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            201,
            "collector",
            lambda: self._flow.start_collector(
                project_id=_text(payload, "project_id"),
                protocol=_text(payload, "protocol"),
                bind_host=_optional_text(
                    payload.get("bind_host", "127.0.0.1"), "bind_host"
                ),
                port=_integer(payload.get("port", 0), "port"),
                lab_opt_in=payload.get("lab_opt_in") is True,
            ),
        )

    def _generate_flow(self, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            200,
            "receipt",
            lambda: self._flow.generate(
                collector_id=_text(payload, "collector_id"),
                unit_count=_integer(payload.get("unit_count", 1), "unit_count"),
                records_per_unit=_integer(payload.get("records_per_unit", 1), "records_per_unit"),
                seed=_integer(payload.get("seed", 1), "seed"),
                initial_sequence=_integer(payload.get("initial_sequence", 100), "initial_sequence"),
                include_options=payload.get("include_options") is True,
                include_redefinition=payload.get("include_redefinition") is True,
                include_reboot=payload.get("include_reboot") is True,
                rate_per_second=_number(payload.get("rate_per_second", 10), "rate_per_second"),
                lab_opt_in=payload.get("lab_opt_in") is True,
            ),
        )

    def _analyze_flow_pcapng(self, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            200,
            "receipt",
            lambda: self._flow.analyze_pcapng(
                project_id=_text(payload, "project_id"),
                file_path=_text(payload, "file_path"),
            ),
        )

    def _start_ntp_responder(self, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            201,
            "responder",
            lambda: self._ntp.start_responder(
                project_id=_text(payload, "project_id"),
                host=_text(payload, "host") if payload.get("host") is not None else "127.0.0.1",
                client_cidrs=_text_tuple(
                    payload.get("client_cidrs", ["127.0.0.0/8"]), "client_cidrs"
                ),
                port=_integer(payload.get("port", 0), "port"),
                lease_seconds=_integer(payload.get("lease_seconds", 300), "lease_seconds"),
                max_requests_per_second=_integer(
                    payload.get("max_requests_per_second", 100),
                    "max_requests_per_second",
                ),
                offset_ns=_integer(payload.get("offset_ns", 0), "offset_ns"),
                drift_ppb=_integer(payload.get("drift_ppb", 0), "drift_ppb"),
                jitter_ns=_integer(payload.get("jitter_ns", 0), "jitter_ns"),
                jitter_seed=_integer(payload.get("jitter_seed", 0), "jitter_seed"),
                stratum=_integer(payload.get("stratum", 2), "stratum"),
                leap_indicator=_integer(payload.get("leap_indicator", 0), "leap_indicator"),
                kiss_code=_optional_text(payload.get("kiss_code"), "kiss_code"),
                response_delay_ms=_number(payload.get("response_delay_ms", 0), "response_delay_ms"),
                drop_every_n=_integer(payload.get("drop_every_n", 0), "drop_every_n"),
                malformed_every_n=_integer(
                    payload.get("malformed_every_n", 0), "malformed_every_n"
                ),
                lab_opt_in=payload.get("lab_opt_in") is True,
            ),
        )

    def _query_ntp(self, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            200,
            "receipt",
            lambda: self._ntp.query(
                project_id=_text(payload, "project_id"),
                server_host=_text(payload, "server_host"),
                server_port=_integer(payload.get("server_port"), "server_port"),
                sample_count=_integer(payload.get("sample_count", 3), "sample_count"),
                timeout_seconds=_number(payload.get("timeout_seconds", 1), "timeout_seconds"),
                max_retries=_integer(payload.get("max_retries", 0), "max_retries"),
                sample_interval_seconds=_number(
                    payload.get("sample_interval_seconds", 0.02),
                    "sample_interval_seconds",
                ),
            ),
        )

    def _start_radius_server(self, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            201,
            "server",
            lambda: self._radius.start_server(
                project_id=_text(payload, "project_id"),
                bind_host=_optional_text(payload.get("bind_host", "127.0.0.1"), "bind_host"),
                client_cidr=_optional_text(
                    payload.get("client_cidr", "127.0.0.0/8"), "client_cidr"
                ),
                port=_integer(payload.get("port", 0), "port"),
                credential_ref_id=_text(payload, "credential_ref_id"),
                username=_text(payload, "username"),
                password=_text(payload, "password"),
                default_outcome=_text(payload, "default_outcome"),
                lease_seconds=_integer(payload.get("lease_seconds", 300), "lease_seconds"),
                max_requests_per_second=_number(
                    payload.get("max_requests_per_second", 100), "max_requests_per_second"
                ),
                max_packets=_integer(payload.get("max_packets", 1000), "max_packets"),
                primary_delay_ms=_number(payload.get("primary_delay_ms", 0), "primary_delay_ms"),
                drop_every_n=_integer(payload.get("drop_every_n", 0), "drop_every_n"),
                lab_opt_in=payload.get("lab_opt_in") is True,
            ),
        )

    def _start_tacacs_server(self, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            201,
            "server",
            lambda: self._tacacs.start_server(
                project_id=_text(payload, "project_id"),
                bind_host=_optional_text(payload.get("bind_host", "127.0.0.1"), "bind_host"),
                client_cidr=_optional_text(
                    payload.get("client_cidr", "127.0.0.0/8"), "client_cidr"
                ),
                port=_integer(payload.get("port", 0), "port"),
                credential_ref_id=_text(payload, "credential_ref_id"),
                username=_text(payload, "username"),
                password=_text(payload, "password"),
                otp=_optional_text(payload.get("otp"), "otp"),
                authorized_command=_text(payload, "authorized_command"),
                authorized_argument=_optional_text(
                    payload.get("authorized_argument"), "authorized_argument"
                ),
                lease_seconds=_integer(payload.get("lease_seconds", 300), "lease_seconds"),
                max_requests_per_second=_number(
                    payload.get("max_requests_per_second", 100), "max_requests_per_second"
                ),
                max_connections=_integer(
                    payload.get("max_connections", 8), "max_connections"
                ),
                max_sessions_per_connection=_integer(
                    payload.get("max_sessions_per_connection", 16),
                    "max_sessions_per_connection",
                ),
                idle_timeout_seconds=_number(
                    payload.get("idle_timeout_seconds", 30), "idle_timeout_seconds"
                ),
                response_delay_ms=_number(
                    payload.get("response_delay_ms", 0), "response_delay_ms"
                ),
                drop_every_n=_integer(payload.get("drop_every_n", 0), "drop_every_n"),
                disconnect_every_n=_integer(
                    payload.get("disconnect_every_n", 0), "disconnect_every_n"
                ),
                lab_opt_in=payload.get("lab_opt_in") is True,
            ),
        )

    def _refresh_nms_status(self, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            200,
            "refresh",
            lambda: self._nms.refresh_status(
                project_id=_text(payload, "project_id"),
                stale_after_seconds=_integer(
                    payload.get("stale_after_seconds", 300), "stale_after_seconds"
                ),
            ),
        )

    def _sync_nms_alarms(self, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            200,
            "sync",
            lambda: self._nms.sync_syslog_alarms(
                project_id=_text(payload, "project_id"),
                limit=_integer(payload.get("limit", 200), "limit"),
            ),
        )

    def _run_tacacs_generator(self, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            200,
            "receipt",
            lambda: self._tacacs.run_generator(
                project_id=_text(payload, "project_id"),
                destination_port=_integer(payload.get("destination_port"), "destination_port"),
                credential_ref_id=_text(payload, "credential_ref_id"),
                action=_text(payload, "action"),
                username=_text(payload, "username"),
                password=_optional_text(payload.get("password"), "password"),
                otp=_optional_text(payload.get("otp"), "otp"),
                auth_type=_optional_text(payload.get("auth_type"), "auth_type") or "ascii",
                command=_optional_text(payload.get("command"), "command") or "show",
                command_argument=_optional_text(
                    payload.get("command_argument"), "command_argument"
                ),
                accounting_event=_optional_text(
                    payload.get("accounting_event"), "accounting_event"
                )
                or "start",
                task_id=_optional_text(payload.get("task_id"), "task_id")
                or "workbench-task",
                count=_integer(payload.get("count", 1), "count"),
                sessions_per_second=_number(
                    payload.get("sessions_per_second", 10), "sessions_per_second"
                ),
                timeout_seconds=_number(payload.get("timeout_seconds", 2), "timeout_seconds"),
                seed=_integer(payload.get("seed", 1), "seed"),
                single_connection=payload.get("single_connection") is not False,
                lab_opt_in=payload.get("lab_opt_in") is True,
            ),
        )

    def _start_radius_peer(self, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            201,
            "peer",
            lambda: self._radius.start_peer(
                project_id=_text(payload, "project_id"),
                port=_integer(payload.get("port", 0), "port"),
                credential_ref_id=_text(payload, "credential_ref_id"),
                outcome=_text(payload, "outcome"),
                error_cause=_integer(payload.get("error_cause", 503), "error_cause"),
                lab_opt_in=payload.get("lab_opt_in") is True,
            ),
        )

    def _run_radius_nas(self, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            200,
            "receipt",
            lambda: self._radius.run_nas(
                project_id=_text(payload, "project_id"),
                destination_port=_integer(payload.get("destination_port"), "destination_port"),
                credential_ref_id=_text(payload, "credential_ref_id"),
                action=_text(payload, "action"),
                username=_text(payload, "username"),
                password=_optional_text(payload.get("password"), "password"),
                auth_method=_optional_text(payload.get("auth_method"), "auth_method") or "pap",
                accounting_event=_optional_text(
                    payload.get("accounting_event"), "accounting_event"
                )
                or "start",
                session_id=_optional_text(payload.get("session_id"), "session_id")
                or "workbench-session",
                count=_integer(payload.get("count", 1), "count"),
                requests_per_second=_number(
                    payload.get("requests_per_second", 10), "requests_per_second"
                ),
                duplicate_count=_integer(
                    payload.get("duplicate_count", 0), "duplicate_count"
                ),
                timeout_seconds=_number(payload.get("timeout_seconds", 1), "timeout_seconds"),
                seed=_integer(payload.get("seed", 1), "seed"),
                lab_opt_in=payload.get("lab_opt_in") is True,
            ),
        )

    def _run_radius_coa(self, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            200,
            "receipt",
            lambda: self._radius.run_coa(
                project_id=_text(payload, "project_id"),
                destination_port=_integer(payload.get("destination_port"), "destination_port"),
                credential_ref_id=_text(payload, "credential_ref_id"),
                action=_text(payload, "action"),
                selector_name=_text(payload, "selector_name"),
                selector_value=_text(payload, "selector_value"),
                duplicate_count=_integer(
                    payload.get("duplicate_count", 0), "duplicate_count"
                ),
                replay_count=_integer(payload.get("replay_count", 0), "replay_count"),
                requests_per_second=_number(
                    payload.get("requests_per_second", 10), "requests_per_second"
                ),
                timeout_seconds=_number(payload.get("timeout_seconds", 1), "timeout_seconds"),
                seed=_integer(payload.get("seed", 1), "seed"),
                lab_opt_in=payload.get("lab_opt_in") is True,
            ),
        )

    def _execute_file_transfer(self, payload: Mapping[str, Any]) -> ApiResponse:
        ciphers = payload.get("cipher_allowlist", [])
        if not isinstance(ciphers, list) or not all(isinstance(item, str) for item in ciphers):
            raise ApiProblem(400, "FILE_TRANSFER_CIPHERS_INVALID", "cipher_allowlist is invalid")
        return self._service_response(
            200,
            "receipt",
            lambda: self._file_transfer.execute(
                project_id=_text(payload, "project_id"),
                protocol=_text(payload, "protocol"),
                host=_text(payload, "host"),
                port=_integer(payload.get("port"), "port"),
                operation=_text(payload, "operation"),
                credential_ref_id=_optional_text(
                    payload.get("credential_ref_id"), "credential_ref_id"
                ),
                remote_path=_optional_text(payload.get("remote_path"), "remote_path"),
                secondary_remote_path=_optional_text(
                    payload.get("secondary_remote_path"), "secondary_remote_path"
                ),
                local_path=_optional_text(payload.get("local_path"), "local_path"),
                secondary_local_path=_optional_text(
                    payload.get("secondary_local_path"), "secondary_local_path"
                ),
                data_mode=_optional_text(payload.get("data_mode"), "data_mode") or "passive",
                transfer_mode=_optional_text(payload.get("transfer_mode"), "transfer_mode")
                or "image",
                verify_redownload=payload.get("verify_redownload") is not False,
                allow_overwrite=payload.get("allow_overwrite") is True,
                trust_store_path=_optional_text(
                    payload.get("trust_store_path"), "trust_store_path"
                ),
                expected_server_identity=_optional_text(
                    payload.get("expected_server_identity"), "expected_server_identity"
                ),
                cipher_allowlist=tuple(ciphers),
                pinned_certificate_sha256=_optional_text(
                    payload.get("pinned_certificate_sha256"), "pinned_certificate_sha256"
                ),
                client_certificate_path=_optional_text(
                    payload.get("client_certificate_path"), "client_certificate_path"
                ),
                client_private_key_path=_optional_text(
                    payload.get("client_private_key_path"), "client_private_key_path"
                ),
                client_private_key_password=_optional_text(
                    payload.get("client_private_key_password"), "client_private_key_password"
                ),
                lab_opt_in=payload.get("lab_opt_in") is True,
            ),
        )

    def _execute_cli(self, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            200,
            "receipt",
            lambda: self._cli.execute(
                endpoint_id=_text(payload, "endpoint_id"),
                command=_text(payload, "command"),
                channel_mode=_text(payload, "channel_mode"),
                telnet_lab_opt_in=payload.get("telnet_lab_opt_in") is True,
                jump_endpoint_id=_optional_text(
                    payload.get("jump_endpoint_id"), "jump_endpoint_id"
                )
                or None,
                jump_approval_id=_optional_text(
                    payload.get("jump_approval_id"), "jump_approval_id"
                )
                or None,
                jump_approved_at_ns=_optional_integer(
                    payload.get("jump_approved_at_ns"), "jump_approved_at_ns"
                ),
                jump_expires_at_ns=_optional_integer(
                    payload.get("jump_expires_at_ns"), "jump_expires_at_ns"
                ),
                jump_approval_confirmed=payload.get("jump_approval_confirmed") is True,
            ),
        )

    def _observe_cli_host_key(self, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            200,
            "observation",
            lambda: self._cli.observe_host_key(
                host=_text(payload, "host"),
                port=_integer(payload.get("port"), "port"),
                timeout_ms=_integer(payload.get("timeout_ms"), "timeout_ms"),
            ),
        )

    def _import_analytics_jsonl(self, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            201,
            "import",
            lambda: self._analytics.import_jsonl(
                project_id=_text(payload, "project_id"),
                content=_source(payload, "content"),
            ),
        )

    def _sync_analytics(self, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            200,
            "sync",
            lambda: self._analytics.sync_observations(
                project_id=_text(payload, "project_id"),
                protocols=_text_tuple(payload.get("protocols", []), "protocols"),
                max_rows=_integer(payload.get("max_rows", 1000), "max_rows"),
            ),
        )

    def _query_analytics(self, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            200,
            "page",
            lambda: self._analytics.query(
                project_id=_text(payload, "project_id"),
                run_ids=_text_tuple(payload.get("run_ids", []), "run_ids"),
                protocols=_text_tuple(payload.get("protocols", []), "protocols"),
                device_ids=_text_tuple(payload.get("device_ids", []), "device_ids"),
                schema_versions=_integer_tuple(
                    payload.get("schema_versions", []), "schema_versions"
                ),
                received_at_start_ns=_optional_integer(
                    payload.get("received_at_start_ns"), "received_at_start_ns"
                ),
                received_at_end_ns=_optional_integer(
                    payload.get("received_at_end_ns"), "received_at_end_ns"
                ),
                after_received_at_ns=_optional_integer(
                    payload.get("after_received_at_ns"), "after_received_at_ns"
                ),
                after_event_id=_optional_text(
                    payload.get("after_event_id"), "after_event_id"
                )
                or None,
                limit=_integer(payload.get("limit", 200), "limit"),
            ),
        )

    def _preflight_analytics_retention(self, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            200,
            "preflight",
            lambda: self._analytics.preflight_retention(
                days=_integer(payload.get("days"), "days"),
                byte_quota=_integer(payload.get("byte_quota"), "byte_quota"),
            ),
        )

    def _execute_analytics_retention(self, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            200,
            "execution",
            lambda: self._analytics.execute_retention(
                days=_integer(payload.get("days"), "days"),
                byte_quota=_integer(payload.get("byte_quota"), "byte_quota"),
                previewed_at_ns=_integer(
                    payload.get("previewed_at_ns"), "previewed_at_ns"
                ),
                expires_at_ns=_integer(payload.get("expires_at_ns"), "expires_at_ns"),
                preview_sha256=_text(payload, "preview_sha256"),
                approval_binding_hash=_text(payload, "approval_binding_hash"),
                approval_confirmed=payload.get("approval_confirmed") is True,
            ),
        )

    def _start_analytics_backup(self, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            202,
            "job",
            lambda: self._analytics.start_closed_backup(
                target_directory=_text(payload, "target_directory"),
                quiesce_confirmed=payload.get("quiesce_confirmed") is True,
            ),
        )

    def _start_portability_preflight(self, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            202,
            "job",
            lambda: self._analytics.start_portability_preflight(
                package_path=_text(payload, "package_path"),
                destination_root=_text(payload, "destination_root"),
            ),
        )

    def _start_portability_import(self, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            202,
            "job",
            lambda: self._analytics.start_portability_import(
                package_path=_text(payload, "package_path"),
                destination_root=_text(payload, "destination_root"),
                expires_at_ns=_integer(payload.get("expires_at_ns"), "expires_at_ns"),
                approval_binding_hash=_text(
                    payload, "approval_binding_hash"
                ),
                approval_confirmed=payload.get("approval_confirmed") is True,
            ),
        )

    def _preflight_cli_jump(self, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            200,
            "preflight",
            lambda: self._cli.preflight_jump(
                target_endpoint_id=_text(payload, "target_endpoint_id"),
                jump_endpoint_id=_text(payload, "jump_endpoint_id"),
            ),
        )

    def _execute_snmp_read(self, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            200,
            "receipt",
            lambda: self._snmp.execute_read(
                endpoint_id=_text(payload, "endpoint_id"),
                operation=_text(payload, "operation"),
                oids=_text(payload, "oids"),
                max_repetitions=_integer(payload.get("max_repetitions", 10), "max_repetitions"),
            ),
        )

    def _start_snmp_agent(self, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            201,
            "agent",
            lambda: self._snmp.start_agent(
                endpoint_id=_text(payload, "endpoint_id"),
                fixture_json=_optional_text(payload.get("fixture_json"), "fixture_json"),
                mib_import_id=_optional_text(
                    payload.get("mib_import_id"), "mib_import_id"
                ),
                restart_state_policy=_text(payload, "restart_state_policy"),
                lease_seconds=_integer(payload.get("lease_seconds", 300), "lease_seconds"),
                lab_opt_in=payload.get("lab_opt_in") is True,
            ),
        )

    def _preflight_snmp_mib_import(self, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            200,
            "preflight",
            lambda: self._snmp.preflight_mib_import(
                endpoint_id=_text(payload, "endpoint_id"),
                manifest_json=_source(payload, "manifest_json"),
                mib_source=_source(payload, "mib_source"),
                instances_json=_source(payload, "instances_json"),
            ),
        )

    def _import_snmp_mib(self, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            201,
            "mib_import",
            lambda: self._snmp.import_mib(
                endpoint_id=_text(payload, "endpoint_id"),
                manifest_json=_source(payload, "manifest_json"),
                mib_source=_source(payload, "mib_source"),
                instances_json=_source(payload, "instances_json"),
                approval_binding_hash=_text(payload, "approval_binding_hash"),
                approval_expires_at_ns=_integer(
                    payload.get("approval_expires_at_ns"), "approval_expires_at_ns"
                ),
                approval_confirmed=payload.get("approval_confirmed") is True,
            ),
        )

    def _start_snmp_notification_receiver(
        self, payload: Mapping[str, Any]
    ) -> ApiResponse:
        return self._service_response(
            201,
            "receiver",
            lambda: self._snmp.start_notification_receiver(
                endpoint_id=_text(payload, "endpoint_id"),
                port=_integer(payload.get("port", 0), "port"),
                lease_seconds=_integer(payload.get("lease_seconds", 300), "lease_seconds"),
                lab_opt_in=payload.get("lab_opt_in") is True,
            ),
        )

    def _send_snmp_notification(self, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            200,
            "receipt",
            lambda: self._snmp.send_notification(
                endpoint_id=_text(payload, "endpoint_id"),
                receiver_id=_text(payload, "receiver_id"),
                version=_text(payload, "version"),
                kind=_text(payload, "kind"),
                notification_oid=_text(payload, "notification_oid"),
                varbind_oid=_optional_text(payload.get("varbind_oid"), "varbind_oid") or "",
                varbind_type=_optional_text(payload.get("varbind_type"), "varbind_type")
                or "INTEGER",
                varbind_value=str(payload.get("varbind_value", "")),
                count=_integer(payload.get("count", 1), "count"),
                rate_per_second=_number(
                    payload.get("rate_per_second", 10), "rate_per_second"
                ),
                retry_count=_integer(payload.get("retry_count", 0), "retry_count"),
                timeout_seconds=_number(
                    payload.get("timeout_seconds", 1), "timeout_seconds"
                ),
                seed=_integer(payload.get("seed", 1), "seed"),
                lab_opt_in=payload.get("lab_opt_in") is True,
            ),
        )

    def _preflight_snmp_set(self, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            200,
            "preflight",
            lambda: self._snmp.preflight_set(
                endpoint_id=_text(payload, "endpoint_id"),
                oid=_text(payload, "oid"),
                value_type=_text(payload, "value_type"),
                value=_set_value(payload, "value"),
            ),
        )

    def _execute_snmp_set(self, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            200,
            "receipt",
            lambda: self._snmp.execute_set(
                endpoint_id=_text(payload, "endpoint_id"),
                oid=_text(payload, "oid"),
                value_type=_text(payload, "value_type"),
                value=_set_value(payload, "value"),
                approval_binding_hash=_text(payload, "approval_binding_hash"),
                approval_expires_at_ns=_integer(
                    payload.get("approval_expires_at_ns"), "approval_expires_at_ns"
                ),
                lab_opt_in=payload.get("lab_opt_in") is True,
            ),
        )

    def _execute_read(self, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            200,
            "receipt",
            lambda: self._netconf.execute_read(
                endpoint_id=_text(payload, "endpoint_id"),
                operation=_text(payload, "operation"),
                datastore=_text(payload, "datastore"),
                subtree_filter=_optional_text(payload.get("subtree_filter"), "subtree_filter"),
            ),
        )

    def _execute_yang_library(self, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            200,
            "receipt",
            lambda: self._netconf.execute_yang_library(
                endpoint_id=_text(payload, "endpoint_id")
            ),
        )

    def _discover_netconf_streams(self, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            200,
            "inventory",
            lambda: self._netconf.discover_streams(
                endpoint_id=_text(payload, "endpoint_id")
            ),
        )

    def _start_netconf_subscription(self, payload: Mapping[str, Any]) -> ApiResponse:
        namespaces = payload.get("xpath_namespaces", {})
        if not isinstance(namespaces, Mapping) or any(
            not isinstance(key, str) or not isinstance(value, str)
            for key, value in namespaces.items()
        ):
            raise ApiProblem(
                400,
                "REQUEST_INVALID",
                "xpath_namespaces must be a string-to-string object",
            )
        return self._service_response(
            201,
            "subscription",
            lambda: self._netconf.start_subscription(
                endpoint_id=_text(payload, "endpoint_id"),
                stream=_text(payload, "stream"),
                filter_kind=_text(payload, "filter_kind"),
                filter_value=_optional_text(payload.get("filter_value"), "filter_value"),
                xpath_namespaces=dict(namespaces),
                start_time=_optional_text(payload.get("start_time"), "start_time"),
                stop_time=_optional_text(payload.get("stop_time"), "stop_time"),
            ),
        )

    def _start_syslog_listener(self, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            201,
            "listener",
            lambda: self._syslog.start_listener(
                project_id=_text(payload, "project_id"),
                transport=_text(payload, "transport"),
                port=_integer(payload.get("port", 0), "port"),
                framing=_text(payload, "framing"),
                bind_host=_optional_text(payload.get("bind_host"), "bind_host")
                or "127.0.0.1",
                allowed_source_cidrs=_text_tuple(
                    payload.get("allowed_source_cidrs", ["127.0.0.1/32"]),
                    "allowed_source_cidrs",
                ),
                external_bind_opt_in=payload.get("external_bind_opt_in") is True,
                wildcard_opt_in=payload.get("wildcard_opt_in") is True,
                certificate_path=_optional_text(
                    payload.get("certificate_path"), "certificate_path"
                ),
                private_key_path=_optional_text(
                    payload.get("private_key_path"), "private_key_path"
                ),
                trust_store_path=_optional_text(
                    payload.get("trust_store_path"), "trust_store_path"
                ),
                expected_peer_identity=_optional_text(
                    payload.get("expected_peer_identity"), "expected_peer_identity"
                ),
                cipher=_optional_text(payload.get("cipher"), "cipher")
                or "ECDHE-RSA-AES256-GCM-SHA384",
            ),
        )

    def _generate_syslog(self, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            200,
            "receipt",
            lambda: self._syslog.generate(
                listener_id=_text(payload, "listener_id"),
                replay_mode=_text(payload, "replay_mode"),
                source_event_id=_optional_text(payload.get("source_event_id"), "source_event_id"),
                count=_integer(payload.get("count", 1), "count"),
                rate_per_second=_number(payload.get("rate_per_second", 10), "rate_per_second"),
                seed=_integer(payload.get("seed", 1), "seed"),
                malformed_fixture=_optional_text(
                    payload.get("malformed_fixture"), "malformed_fixture"
                ),
                malformed_every=_optional_integer(
                    payload.get("malformed_every"), "malformed_every"
                ),
                lab_opt_in=payload.get("lab_opt_in") is True,
                client_certificate_path=_optional_text(
                    payload.get("client_certificate_path"), "client_certificate_path"
                ),
                client_private_key_path=_optional_text(
                    payload.get("client_private_key_path"), "client_private_key_path"
                ),
                client_trust_store_path=_optional_text(
                    payload.get("client_trust_store_path"), "client_trust_store_path"
                ),
                tls_server_hostname=_optional_text(
                    payload.get("tls_server_hostname"), "tls_server_hostname"
                ),
                cipher=_optional_text(payload.get("cipher"), "cipher")
                or "ECDHE-RSA-AES256-GCM-SHA384",
            ),
        )

    def _preflight_write(self, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            200,
            "preflight",
            lambda: self._netconf.preflight_write(
                endpoint_id=_text(payload, "endpoint_id"),
                config_xml=_text(payload, "config_xml"),
                confirmed_timeout_seconds=_integer(
                    payload.get("confirmed_timeout_seconds", 120),
                    "confirmed_timeout_seconds",
                ),
                write_mode=str(payload.get("write_mode", "locked")),
            ),
        )

    def _preflight_scenario(self, payload: Mapping[str, Any]) -> ApiResponse:
        parameters = payload.get("parameters", {})
        if not isinstance(parameters, Mapping):
            raise ApiProblem(400, "REQUEST_INVALID", "parameters must be an object")
        return self._service_response(
            200,
            "preflight",
            lambda: self._scenario.preflight(
                project_id=_text(payload, "project_id"),
                source=_source(payload, "scenario"),
                parameters=parameters,
                actor=str(payload.get("actor", "local-operator")),
                seed=_integer(payload.get("seed", 42), "seed"),
            ),
        )

    def _scenario_preflight_action(
        self,
        preflight_id: str,
        action: str,
        payload: Mapping[str, Any],
    ) -> ApiResponse:
        if action == "approve":
            return self._service_response(
                200,
                "approval",
                lambda: self._scenario.approve(
                    preflight_id,
                    approver=str(payload.get("approver", "local-operator")),
                ),
            )
        if action == "start":
            return self._service_response(
                202,
                "execution",
                lambda: self._scenario.start_execution(
                    preflight_id,
                    actor=str(payload.get("actor", "local-operator")),
                    seed=_integer(payload.get("seed", 42), "seed"),
                ),
            )
        return self._service_response(
            200,
            "execution",
            lambda: self._scenario.execute(
                preflight_id,
                actor=str(payload.get("actor", "local-operator")),
                seed=_integer(payload.get("seed", 42), "seed"),
            ),
        )

    def _run_scenario_source(self, payload: Mapping[str, Any]) -> ApiResponse:
        preflight_response = self._preflight_scenario(payload)
        preflight = preflight_response.body["preflight"]
        if preflight["approval_required"]:
            return ApiResponse(202, {"preflight": preflight})
        execution = self._scenario.execute(
            str(preflight["preflight_id"]),
            actor=str(payload.get("actor", "local-operator")),
            seed=_integer(payload.get("seed", 42), "seed"),
        )
        return ApiResponse(201, execution)

    def _download_evidence_export(self, export_id: str) -> ApiResponse:
        content, metadata = self._scenario.export_content(export_id)
        return ApiResponse(
            200,
            content,
            {
                "Cache-Control": "no-store",
                "Content-Disposition": f'attachment; filename="{metadata["filename"]}"',
                "Content-Type": "application/zip",
                "X-Content-SHA256": str(metadata["sha256"]),
            },
        )

    def _create_evidence_export(self, payload: Mapping[str, Any]) -> ApiResponse:
        if _text(payload, "format") != "bundle":
            raise ApiProblem(
                400,
                "EVIDENCE_EXPORT_FORMAT_UNSUPPORTED",
                "bundle is the only supported evidence export format",
            )
        return self._service_response(
            202,
            "job",
            lambda: self._scenario.create_export(_text(payload, "run_id")),
        )

    def _execute_write(self, payload: Mapping[str, Any]) -> ApiResponse:
        return self._service_response(
            200,
            "receipt",
            lambda: self._netconf.execute_write(
                endpoint_id=_text(payload, "endpoint_id"),
                config_xml=_text(payload, "config_xml"),
                confirmed_timeout_seconds=_integer(
                    payload.get("confirmed_timeout_seconds", 120),
                    "confirmed_timeout_seconds",
                ),
                approval_binding_hash=_text(payload, "approval_binding_hash"),
                approval_expires_at=_text(payload, "approval_expires_at"),
                lab_opt_in=payload.get("lab_opt_in") is True,
                write_mode=str(payload.get("write_mode", "locked")),
                global_shared_opt_in=payload.get("global_shared_opt_in") is True,
            ),
        )

    def _service_response(
        self,
        status: int,
        key: str,
        operation: Callable[[], object],
    ) -> ApiResponse:
        try:
            return ApiResponse(status, {key: operation()})
        except WorkbenchServiceError as error:
            raise ApiProblem(error.status, error.code, str(error)) from error

    def _call(self, operation: Callable[[], ApiResponse]) -> tuple[ApiResponse, bool]:
        try:
            return operation(), False
        except WorkbenchServiceError as error:
            raise ApiProblem(error.status, error.code, str(error)) from error


def _query_value(query: Mapping[str, list[str]], key: str) -> str:
    value = _optional_query_value(query, key)
    if value is None:
        raise ApiProblem(400, "QUERY_INVALID", f"{key} is required")
    return value


def _optional_query_value(query: Mapping[str, list[str]], key: str) -> str | None:
    values = query.get(key)
    if values is None:
        return None
    if len(values) != 1 or not values[0]:
        raise ApiProblem(400, "QUERY_INVALID", f"{key} must occur exactly once")
    return values[0]


def _text(payload: Mapping[str, Any], key: str) -> str:
    value = payload.get(key)
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise ApiProblem(400, "REQUEST_INVALID", f"{key} must be a non-empty string")
    return value


def _source(payload: Mapping[str, Any], key: str) -> str:
    value = payload.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ApiProblem(400, "REQUEST_INVALID", f"{key} must contain text")
    return value


def _optional_text(value: object, key: str) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ApiProblem(400, "REQUEST_INVALID", f"{key} must be a string")
    return value


def _integer(value: object, key: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ApiProblem(400, "REQUEST_INVALID", f"{key} must be an integer")
    return value


def _optional_integer(value: object, key: str) -> int | None:
    if value is None:
        return None
    return _integer(value, key)


def _text_tuple(value: object, key: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ApiProblem(400, "REQUEST_INVALID", f"{key} must be a string list")
    return tuple(value)


def _integer_tuple(value: object, key: str) -> tuple[int, ...]:
    if not isinstance(value, list) or any(
        isinstance(item, bool) or not isinstance(item, int) for item in value
    ):
        raise ApiProblem(400, "REQUEST_INVALID", f"{key} must be an integer list")
    return tuple(value)


def _number(value: object, key: str) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ApiProblem(400, "REQUEST_INVALID", f"{key} must be a number")
    return float(value)


def _query_integer(query: Mapping[str, list[str]], key: str, *, default: int) -> int:
    value = _optional_query_value(query, key)
    if value is None:
        return default
    try:
        return int(value)
    except ValueError as cause:
        raise ApiProblem(400, "QUERY_INVALID", f"{key} must be an integer") from cause


def _set_value(payload: Mapping[str, Any], key: str) -> str:
    value = payload.get(key)
    if not isinstance(value, str):
        raise ApiProblem(400, "REQUEST_INVALID", f"{key} must be a string")
    return value
