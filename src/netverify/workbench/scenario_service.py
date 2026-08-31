"""Scenario authoring, safety approval, and execution for the local workbench."""

from __future__ import annotations

import asyncio
import hashlib
import json
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from netverify.domain import RunState, SafetyClass, StepState
from netverify.engine import ProjectDeviceService, RunStateService, TransitionRun
from netverify.evidence import (
    EvidenceService,
    SaveScenarioVersion,
    create_evidence_bundle,
    verify_evidence_bundle,
)
from netverify.scenario import (
    ActionOutcome,
    ActionRegistration,
    ActionRequest,
    RunScenario,
    ScenarioApproval,
    ScenarioApprovalContext,
    ScenarioDefinition,
    ScenarioRunner,
    ScenarioValidationError,
    create_execution_snapshot,
    issue_scenario_approval,
    parse_and_compile_scenario,
    scenario_requires_approval,
)
from netverify.storage import Repository, canonical_json, new_uuid7

from .cli_service import CliWorkbenchService
from .file_transfer_service import FileTransferWorkbenchService
from .flow_service import FlowWorkbenchService
from .netconf_service import NetconfWorkbenchService, WorkbenchServiceError
from .ntp_service import NtpWorkbenchService
from .radius_service import RadiusWorkbenchService
from .snmp_service import SnmpWorkbenchService
from .syslog_service import SyslogWorkbenchService
from .tacacs_service import TacacsWorkbenchService

_APPROVAL_TTL_NS = 15 * 60 * 1_000_000_000
_POLICY_HASH = hashlib.sha256(b"netverify.local-workbench-policy/v1").hexdigest()
_FIXTURE_HASH = hashlib.sha256(b"netverify.local-workbench-fixture/v1").hexdigest()
_MAX_EXPORT_JOBS = 20

_ACTION_HELP: dict[str, dict[str, object]] = {
    "core.pass": {"target": None, "required_inputs": [], "optional_inputs": ["any JSON values"]},
    "wait.delay": {"target": None, "required_inputs": [], "optional_inputs": ["milliseconds"]},
    "assert.equals": {
        "target": None,
        "required_inputs": ["actual", "expected"],
        "optional_inputs": [],
    },
    "assert.contains": {
        "target": None,
        "required_inputs": ["container", "expected"],
        "optional_inputs": [],
    },
    "cli.execute": {
        "target": "CLI endpoint ID",
        "required_inputs": ["command"],
        "optional_inputs": ["channel_mode"],
    },
    "snmp.get": {
        "target": "SNMP endpoint ID",
        "required_inputs": ["oids"],
        "optional_inputs": ["max_repetitions"],
    },
    "snmp.walk": {
        "target": "SNMP endpoint ID",
        "required_inputs": ["oids"],
        "optional_inputs": ["max_repetitions"],
    },
    "snmp.set": {
        "target": "SNMP endpoint ID",
        "required_inputs": ["oid", "value_type", "value"],
        "optional_inputs": [],
    },
    "netconf.get": {
        "target": "NETCONF endpoint ID",
        "required_inputs": [],
        "optional_inputs": ["datastore", "subtree_filter"],
    },
    "netconf.get_config": {
        "target": "NETCONF endpoint ID",
        "required_inputs": [],
        "optional_inputs": ["datastore", "subtree_filter"],
    },
    "netconf.edit_config": {
        "target": "NETCONF endpoint ID",
        "required_inputs": ["config_xml"],
        "optional_inputs": ["confirmed_timeout_seconds"],
    },
    "syslog.listener.start": {
        "target": None,
        "required_inputs": [],
        "optional_inputs": [
            "transport", "port", "framing", "certificate_path", "private_key_path",
            "trust_store_path", "expected_peer_identity", "cipher",
        ],
    },
    "syslog.listener.stop": {
        "target": "listener ID",
        "required_inputs": [],
        "optional_inputs": [],
    },
    "syslog.generate": {
        "target": "listener ID",
        "required_inputs": [],
        "optional_inputs": [
            "replay_mode", "source_event_id", "count", "rate_per_second", "seed",
            "malformed_fixture", "malformed_every", "TLS client fields",
        ],
    },
    "file.server.start": {
        "target": None,
        "required_inputs": ["root_path"],
        "optional_inputs": [
            "protocol", "port", "credential_ref_id", "allow_overwrite",
            "passive_port_min", "passive_port_max",
        ],
    },
    "file.server.stop": {
        "target": "file server ID",
        "required_inputs": [],
        "optional_inputs": [],
    },
    "file.transfer": {
        "target": None,
        "required_inputs": ["port", "operation"],
        "optional_inputs": [
            "protocol", "host", "credential_ref_id", "remote_path", "local_path",
            "secondary paths", "data_mode", "transfer_mode", "FTPS trust fields",
        ],
    },
    "flow.collector.start": {
        "target": None,
        "required_inputs": [],
        "optional_inputs": ["protocol", "bind_host", "port"],
    },
    "flow.collector.stop": {
        "target": "collector ID",
        "required_inputs": [],
        "optional_inputs": [],
    },
    "flow.generate": {
        "target": "collector ID",
        "required_inputs": [],
        "optional_inputs": [
            "unit_count", "records_per_unit", "seed", "initial_sequence",
            "include_options", "include_redefinition", "include_reboot", "rate_per_second",
        ],
    },
    "ntp.responder.start": {
        "target": None,
        "required_inputs": [],
        "optional_inputs": [
            "port", "lease_seconds", "max_requests_per_second", "offset_ns", "drift_ppb",
            "jitter_ns", "jitter_seed", "stratum", "leap_indicator", "kiss_code",
            "response_delay_ms", "drop_every_n", "malformed_every_n",
        ],
    },
    "ntp.responder.stop": {
        "target": "responder ID",
        "required_inputs": [],
        "optional_inputs": [],
    },
    "ntp.query": {
        "target": None,
        "required_inputs": ["server_port"],
        "optional_inputs": [
            "server_host", "sample_count", "timeout_seconds", "max_retries",
            "sample_interval_seconds",
        ],
    },
    "radius.server.start": {
        "target": None,
        "required_inputs": ["credential_ref_id", "username", "password"],
        "optional_inputs": [
            "port", "default_outcome", "lease_seconds", "max_requests_per_second",
            "max_packets", "primary_delay_ms", "drop_every_n",
        ],
    },
    "radius.server.stop": {
        "target": "RADIUS server ID",
        "required_inputs": [],
        "optional_inputs": [],
    },
    "radius.peer.start": {
        "target": None,
        "required_inputs": ["credential_ref_id"],
        "optional_inputs": ["port", "outcome", "error_cause"],
    },
    "radius.peer.stop": {
        "target": "RADIUS peer ID",
        "required_inputs": [],
        "optional_inputs": [],
    },
    "radius.nas": {
        "target": None,
        "required_inputs": ["destination_port", "credential_ref_id", "username"],
        "optional_inputs": [
            "action", "password", "auth_method", "accounting_event", "session_id", "count",
            "requests_per_second", "duplicate_count", "timeout_seconds", "seed",
        ],
    },
    "radius.coa": {
        "target": None,
        "required_inputs": [
            "destination_port", "credential_ref_id", "selector_value",
        ],
        "optional_inputs": [
            "action", "selector_name", "duplicate_count", "replay_count",
            "requests_per_second", "timeout_seconds", "seed",
        ],
    },
    "tacacs.server.start": {
        "target": None,
        "required_inputs": ["credential_ref_id", "username", "password"],
        "optional_inputs": [
            "port", "otp", "authorized_command", "authorized_argument", "lease_seconds",
            "max_requests_per_second", "max_connections", "max_sessions_per_connection",
            "idle_timeout_seconds", "response_delay_ms", "drop_every_n",
            "disconnect_every_n",
        ],
    },
    "tacacs.server.stop": {
        "target": "TACACS+ server ID",
        "required_inputs": [],
        "optional_inputs": [],
    },
    "tacacs.generate": {
        "target": None,
        "required_inputs": ["destination_port", "credential_ref_id", "username"],
        "optional_inputs": [
            "action", "password", "otp", "auth_type", "command", "command_argument",
            "accounting_event", "task_id", "count", "sessions_per_second",
            "timeout_seconds", "seed", "single_connection",
        ],
    },
}


@dataclass(slots=True)
class _PreparedScenario:
    id: str
    project_id: str
    actor: str
    definition: ScenarioDefinition
    scenario_version_id: str
    scenario_hash: str
    parameters: dict[str, object]
    inventory_snapshot: dict[str, object]
    context: ScenarioApprovalContext
    created_at_ns: int
    expires_at_ns: int
    approval: ScenarioApproval | None = None


@dataclass(slots=True)
class _ScenarioJob:
    preflight_id: str
    ready: threading.Event = field(default_factory=threading.Event)
    cancel: threading.Event = field(default_factory=threading.Event)
    run_id: str | None = None
    result: dict[str, object] | None = None
    error: WorkbenchServiceError | None = None
    thread: threading.Thread | None = None


@dataclass(frozen=True, slots=True)
class _EvidenceExportJob:
    id: str
    run_id: str
    filename: str
    content: bytes
    sha256: str
    index: Mapping[str, object]
    created_at_ns: int


class _ProtocolActionAdapter:
    def __init__(
        self,
        cli: CliWorkbenchService,
        snmp: SnmpWorkbenchService,
        netconf: NetconfWorkbenchService,
        syslog: SyslogWorkbenchService,
        file_transfer: FileTransferWorkbenchService,
        flow: FlowWorkbenchService,
        ntp: NtpWorkbenchService,
        radius: RadiusWorkbenchService,
        tacacs: TacacsWorkbenchService,
        states: RunStateService,
    ) -> None:
        self._cli = cli
        self._snmp = snmp
        self._netconf = netconf
        self._syslog = syslog
        self._file_transfer = file_transfer
        self._flow = flow
        self._ntp = ntp
        self._radius = radius
        self._tacacs = tacacs
        self._states = states

    async def execute(self, request: ActionRequest) -> ActionOutcome:
        try:
            if request.action == "core.pass":
                return _passed(dict(request.inputs))
            if request.action == "wait.delay":
                milliseconds = _bounded_int(request.inputs.get("milliseconds", 100), 0, 5_000)
                await asyncio.sleep(milliseconds / 1000)
                return _passed({"milliseconds": milliseconds})
            if request.action == "assert.equals":
                matches = request.inputs.get("actual") == request.inputs.get("expected")
                return ActionOutcome(
                    state=StepState.PASSED if matches else StepState.FAILED,
                    reason_code="ASSERTION_MATCHED" if matches else "ASSERTION_MISMATCH",
                    outputs={"matched": matches},
                )
            if request.action == "assert.contains":
                container = request.inputs.get("container")
                expected = request.inputs.get("expected")
                try:
                    matches = expected in container  # type: ignore[operator]
                except TypeError:
                    matches = False
                return ActionOutcome(
                    state=StepState.PASSED if matches else StepState.FAILED,
                    reason_code="ASSERTION_MATCHED" if matches else "ASSERTION_MISMATCH",
                    outputs={"matched": matches},
                )
            if request.action == "cli.execute":
                receipt = await asyncio.to_thread(
                    self._cli.execute,
                    endpoint_id=_target(request),
                    command=_text(request.inputs, "command"),
                    channel_mode=str(request.inputs.get("channel_mode", "exec")),
                    telnet_lab_opt_in=True,
                )
                return _receipt_outcome(receipt)
            if request.action in {"snmp.get", "snmp.walk"}:
                receipt = await asyncio.to_thread(
                    self._snmp.execute_read,
                    endpoint_id=_target(request),
                    operation=request.action.rpartition(".")[2].upper(),
                    oids=_text(request.inputs, "oids"),
                    max_repetitions=_bounded_int(
                        request.inputs.get("max_repetitions", 25), 1, 100
                    ),
                )
                return _receipt_outcome(receipt)
            if request.action == "snmp.set":
                endpoint_id = _target(request)
                oid = _text(request.inputs, "oid")
                value_type = _text(request.inputs, "value_type")
                value = _text(request.inputs, "value")
                preflight = await asyncio.to_thread(
                    self._snmp.preflight_set,
                    endpoint_id=endpoint_id,
                    oid=oid,
                    value_type=value_type,
                    value=value,
                )
                receipt = await asyncio.to_thread(
                    self._snmp.execute_set,
                    endpoint_id=endpoint_id,
                    oid=oid,
                    value_type=value_type,
                    value=value,
                    approval_binding_hash=str(preflight["approval_binding_hash"]),
                    approval_expires_at_ns=int(preflight["approval_expires_at_ns"]),
                    lab_opt_in=True,
                )
                return _receipt_outcome(receipt)
            if request.action in {"netconf.get", "netconf.get_config"}:
                receipt = await asyncio.to_thread(
                    self._netconf.execute_read,
                    endpoint_id=_target(request),
                    operation="get-config" if request.action.endswith("get_config") else "get",
                    datastore=str(request.inputs.get("datastore", "running")),
                    subtree_filter=str(request.inputs.get("subtree_filter", "")),
                )
                return _receipt_outcome(receipt)
            if request.action == "netconf.edit_config":
                endpoint_id = _target(request)
                config_xml = _text(request.inputs, "config_xml")
                timeout = _bounded_int(
                    request.inputs.get("confirmed_timeout_seconds", 120), 30, 600
                )
                preflight = await asyncio.to_thread(
                    self._netconf.preflight_write,
                    endpoint_id=endpoint_id,
                    config_xml=config_xml,
                    confirmed_timeout_seconds=timeout,
                )
                receipt = await asyncio.to_thread(
                    self._netconf.execute_write,
                    endpoint_id=endpoint_id,
                    config_xml=config_xml,
                    confirmed_timeout_seconds=timeout,
                    approval_binding_hash=str(preflight["approval_binding_hash"]),
                    approval_expires_at=str(preflight["approval_expires_at"]),
                    lab_opt_in=True,
                )
                return _receipt_outcome(receipt)
            if request.action == "syslog.listener.start":
                result = await asyncio.to_thread(
                    self._syslog.start_listener,
                    project_id=self._project_id(request),
                    transport=str(request.inputs.get("transport", "udp")),
                    port=_bounded_int(request.inputs.get("port", 0), 0, 65_535),
                    framing=str(request.inputs.get("framing", "auto")),
                    certificate_path=_optional_text(request.inputs.get("certificate_path")),
                    private_key_path=_optional_text(request.inputs.get("private_key_path")),
                    trust_store_path=_optional_text(request.inputs.get("trust_store_path")),
                    expected_peer_identity=_optional_text(
                        request.inputs.get("expected_peer_identity")
                    ),
                    cipher=str(
                        request.inputs.get("cipher", "ECDHE-RSA-AES256-GCM-SHA384")
                    ),
                )
                return _service_outcome(result)
            if request.action == "syslog.listener.stop":
                return _service_outcome(
                    await asyncio.to_thread(self._syslog.stop_listener, _target(request))
                )
            if request.action == "syslog.generate":
                receipt = await asyncio.to_thread(
                    self._syslog.generate,
                    listener_id=_target(request),
                    replay_mode=str(request.inputs.get("replay_mode", "generate")),
                    source_event_id=_optional_text(request.inputs.get("source_event_id")),
                    count=_bounded_int(request.inputs.get("count", 1), 1, 10_000),
                    rate_per_second=_number(request.inputs.get("rate_per_second", 10.0)),
                    seed=_input_seed(request),
                    malformed_fixture=_optional_text(
                        request.inputs.get("malformed_fixture")
                    ),
                    malformed_every=_optional_int(request.inputs.get("malformed_every")),
                    lab_opt_in=True,
                    client_certificate_path=_optional_text(
                        request.inputs.get("client_certificate_path")
                    ),
                    client_private_key_path=_optional_text(
                        request.inputs.get("client_private_key_path")
                    ),
                    client_trust_store_path=_optional_text(
                        request.inputs.get("client_trust_store_path")
                    ),
                    tls_server_hostname=_optional_text(
                        request.inputs.get("tls_server_hostname")
                    ),
                    cipher=str(
                        request.inputs.get("cipher", "ECDHE-RSA-AES256-GCM-SHA384")
                    ),
                )
                return _receipt_outcome(receipt)
            if request.action == "file.server.start":
                result = await asyncio.to_thread(
                    self._file_transfer.start_server,
                    project_id=self._project_id(request),
                    protocol=str(request.inputs.get("protocol", "tftp")),
                    root_path=_text(request.inputs, "root_path"),
                    port=_bounded_int(request.inputs.get("port", 0), 0, 65_535),
                    credential_ref_id=_optional_text(
                        request.inputs.get("credential_ref_id")
                    ),
                    allow_overwrite=_boolean(request.inputs.get("allow_overwrite", False)),
                    passive_port_min=_bounded_int(
                        request.inputs.get("passive_port_min", 50_000), 1, 65_535
                    ),
                    passive_port_max=_bounded_int(
                        request.inputs.get("passive_port_max", 50_020), 1, 65_535
                    ),
                    lab_opt_in=True,
                )
                return _service_outcome(result)
            if request.action == "file.server.stop":
                return _service_outcome(
                    await asyncio.to_thread(self._file_transfer.stop_server, _target(request))
                )
            if request.action == "file.transfer":
                receipt = await asyncio.to_thread(
                    self._file_transfer.execute,
                    project_id=self._project_id(request),
                    protocol=str(request.inputs.get("protocol", "tftp")),
                    host=str(request.inputs.get("host", "127.0.0.1")),
                    port=_bounded_int(request.inputs.get("port"), 1, 65_535),
                    operation=_text(request.inputs, "operation"),
                    credential_ref_id=_optional_text(
                        request.inputs.get("credential_ref_id")
                    ),
                    remote_path=_optional_text(request.inputs.get("remote_path")),
                    secondary_remote_path=_optional_text(
                        request.inputs.get("secondary_remote_path")
                    ),
                    local_path=_optional_text(request.inputs.get("local_path")),
                    secondary_local_path=_optional_text(
                        request.inputs.get("secondary_local_path")
                    ),
                    data_mode=str(request.inputs.get("data_mode", "passive")),
                    transfer_mode=str(request.inputs.get("transfer_mode", "image")),
                    verify_redownload=_boolean(
                        request.inputs.get("verify_redownload", True)
                    ),
                    allow_overwrite=_boolean(request.inputs.get("allow_overwrite", False)),
                    trust_store_path=_optional_text(
                        request.inputs.get("trust_store_path")
                    ),
                    expected_server_identity=_optional_text(
                        request.inputs.get("expected_server_identity")
                    ),
                    cipher_allowlist=_string_tuple(
                        request.inputs.get(
                            "cipher_allowlist",
                            [
                                "ECDHE-RSA-AES256-GCM-SHA384",
                                "ECDHE-RSA-AES128-GCM-SHA256",
                            ],
                        )
                    ),
                    pinned_certificate_sha256=_optional_text(
                        request.inputs.get("pinned_certificate_sha256")
                    ),
                    client_certificate_path=_optional_text(
                        request.inputs.get("client_certificate_path")
                    ),
                    client_private_key_path=_optional_text(
                        request.inputs.get("client_private_key_path")
                    ),
                    client_private_key_password=_optional_text(
                        request.inputs.get("client_private_key_password")
                    ),
                    lab_opt_in=True,
                )
                return _receipt_outcome(receipt)
            if request.action == "flow.collector.start":
                result = await asyncio.to_thread(
                    self._flow.start_collector,
                    project_id=self._project_id(request),
                    protocol=str(request.inputs.get("protocol", "ipfix")),
                    bind_host=str(request.inputs.get("bind_host", "127.0.0.1")),
                    port=_bounded_int(request.inputs.get("port", 0), 0, 65_535),
                    lab_opt_in=True,
                )
                return _service_outcome(result)
            if request.action == "flow.collector.stop":
                return _service_outcome(
                    await asyncio.to_thread(self._flow.stop_collector, _target(request))
                )
            if request.action == "flow.generate":
                receipt = await asyncio.to_thread(
                    self._flow.generate,
                    collector_id=_target(request),
                    unit_count=_bounded_int(request.inputs.get("unit_count", 1), 1, 1_000),
                    records_per_unit=_bounded_int(
                        request.inputs.get("records_per_unit", 1), 1, 30
                    ),
                    seed=_input_seed(request),
                    initial_sequence=_bounded_int(
                        request.inputs.get("initial_sequence", 0), 0, 0xFFFFFFFF
                    ),
                    include_options=_boolean(request.inputs.get("include_options", False)),
                    include_redefinition=_boolean(
                        request.inputs.get("include_redefinition", False)
                    ),
                    include_reboot=_boolean(request.inputs.get("include_reboot", False)),
                    rate_per_second=_number(request.inputs.get("rate_per_second", 10.0)),
                    lab_opt_in=True,
                )
                return _receipt_outcome(receipt)
            if request.action == "ntp.responder.start":
                result = await asyncio.to_thread(
                    self._ntp.start_responder,
                    project_id=self._project_id(request),
                    port=_bounded_int(request.inputs.get("port", 0), 0, 65_535),
                    lease_seconds=_bounded_int(
                        request.inputs.get("lease_seconds", 300), 1, 86_400
                    ),
                    max_requests_per_second=_bounded_int(
                        request.inputs.get("max_requests_per_second", 100), 1, 10_000
                    ),
                    offset_ns=_bounded_int(
                        request.inputs.get("offset_ns", 0), -(2**63), 2**63 - 1
                    ),
                    drift_ppb=_bounded_int(
                        request.inputs.get("drift_ppb", 0), -1_000_000_000, 1_000_000_000
                    ),
                    jitter_ns=_bounded_int(request.inputs.get("jitter_ns", 0), 0, 2**63 - 1),
                    jitter_seed=_bounded_int(
                        request.inputs.get("jitter_seed", _input_seed(request)),
                        0,
                        2**63 - 1,
                    ),
                    stratum=_bounded_int(request.inputs.get("stratum", 2), 0, 16),
                    leap_indicator=_bounded_int(
                        request.inputs.get("leap_indicator", 0), 0, 3
                    ),
                    kiss_code=(
                        _optional_text(request.inputs.get("kiss_code")) or None
                    ),
                    response_delay_ms=_number(
                        request.inputs.get("response_delay_ms", 0.0)
                    ),
                    drop_every_n=_bounded_int(
                        request.inputs.get("drop_every_n", 0), 0, 1_000_000
                    ),
                    malformed_every_n=_bounded_int(
                        request.inputs.get("malformed_every_n", 0), 0, 1_000_000
                    ),
                    lab_opt_in=True,
                )
                return _service_outcome(result)
            if request.action == "ntp.responder.stop":
                return _service_outcome(
                    await asyncio.to_thread(self._ntp.stop_responder, _target(request))
                )
            if request.action == "ntp.query":
                receipt = await asyncio.to_thread(
                    self._ntp.query,
                    project_id=self._project_id(request),
                    server_host=str(request.inputs.get("server_host", "127.0.0.1")),
                    server_port=_bounded_int(request.inputs.get("server_port"), 1, 65_535),
                    sample_count=_bounded_int(request.inputs.get("sample_count", 3), 1, 99),
                    timeout_seconds=_number(request.inputs.get("timeout_seconds", 1.0)),
                    max_retries=_bounded_int(request.inputs.get("max_retries", 1), 0, 5),
                    sample_interval_seconds=_number(
                        request.inputs.get("sample_interval_seconds", 0.05)
                    ),
                )
                return _receipt_outcome(receipt)
            if request.action == "radius.server.start":
                result = await asyncio.to_thread(
                    self._radius.start_server,
                    project_id=self._project_id(request),
                    port=_bounded_int(request.inputs.get("port", 0), 0, 65_535),
                    credential_ref_id=_text(request.inputs, "credential_ref_id"),
                    username=_text(request.inputs, "username"),
                    password=_text(request.inputs, "password"),
                    default_outcome=str(request.inputs.get("default_outcome", "accept")),
                    lease_seconds=_bounded_int(
                        request.inputs.get("lease_seconds", 300), 1, 86_400
                    ),
                    max_requests_per_second=_number(
                        request.inputs.get("max_requests_per_second", 100.0)
                    ),
                    max_packets=_bounded_int(
                        request.inputs.get("max_packets", 1_000), 1, 100_000
                    ),
                    primary_delay_ms=_number(request.inputs.get("primary_delay_ms", 0.0)),
                    drop_every_n=_bounded_int(
                        request.inputs.get("drop_every_n", 0), 0, 100_000
                    ),
                    lab_opt_in=True,
                )
                return _service_outcome(result)
            if request.action == "radius.server.stop":
                return _service_outcome(
                    await asyncio.to_thread(self._radius.stop_server, _target(request))
                )
            if request.action == "radius.peer.start":
                result = await asyncio.to_thread(
                    self._radius.start_peer,
                    project_id=self._project_id(request),
                    port=_bounded_int(request.inputs.get("port", 0), 0, 65_535),
                    credential_ref_id=_text(request.inputs, "credential_ref_id"),
                    outcome=str(request.inputs.get("outcome", "ack")),
                    error_cause=_bounded_int(
                        request.inputs.get("error_cause", 503), 0, 0xFFFFFFFF
                    ),
                    lab_opt_in=True,
                )
                return _service_outcome(result)
            if request.action == "radius.peer.stop":
                return _service_outcome(
                    await asyncio.to_thread(self._radius.stop_peer, _target(request))
                )
            if request.action == "radius.nas":
                receipt = await asyncio.to_thread(
                    self._radius.run_nas,
                    project_id=self._project_id(request),
                    destination_port=_bounded_int(
                        request.inputs.get("destination_port"), 1, 65_535
                    ),
                    credential_ref_id=_text(request.inputs, "credential_ref_id"),
                    action=str(request.inputs.get("action", "access")),
                    username=_text(request.inputs, "username"),
                    password=_optional_text(request.inputs.get("password")),
                    auth_method=str(request.inputs.get("auth_method", "pap")),
                    accounting_event=str(request.inputs.get("accounting_event", "start")),
                    session_id=str(request.inputs.get("session_id", "scenario-session")),
                    count=_bounded_int(request.inputs.get("count", 1), 1, 100),
                    requests_per_second=_number(
                        request.inputs.get("requests_per_second", 10.0)
                    ),
                    duplicate_count=_bounded_int(
                        request.inputs.get("duplicate_count", 0), 0, 16
                    ),
                    timeout_seconds=_number(request.inputs.get("timeout_seconds", 1.0)),
                    seed=_input_seed(request),
                    lab_opt_in=True,
                )
                return _receipt_outcome(receipt)
            if request.action == "radius.coa":
                receipt = await asyncio.to_thread(
                    self._radius.run_coa,
                    project_id=self._project_id(request),
                    destination_port=_bounded_int(
                        request.inputs.get("destination_port"), 1, 65_535
                    ),
                    credential_ref_id=_text(request.inputs, "credential_ref_id"),
                    action=str(request.inputs.get("action", "coa")),
                    selector_name=str(
                        request.inputs.get("selector_name", "Acct-Session-Id")
                    ),
                    selector_value=_text(request.inputs, "selector_value"),
                    duplicate_count=_bounded_int(
                        request.inputs.get("duplicate_count", 0), 0, 16
                    ),
                    replay_count=_bounded_int(request.inputs.get("replay_count", 0), 0, 16),
                    requests_per_second=_number(
                        request.inputs.get("requests_per_second", 10.0)
                    ),
                    timeout_seconds=_number(request.inputs.get("timeout_seconds", 1.0)),
                    seed=_input_seed(request),
                    lab_opt_in=True,
                )
                return _receipt_outcome(receipt)
            if request.action == "tacacs.server.start":
                result = await asyncio.to_thread(
                    self._tacacs.start_server,
                    project_id=self._project_id(request),
                    port=_bounded_int(request.inputs.get("port", 0), 0, 65_535),
                    credential_ref_id=_text(request.inputs, "credential_ref_id"),
                    username=_text(request.inputs, "username"),
                    password=_text(request.inputs, "password"),
                    otp=_optional_text(request.inputs.get("otp")),
                    authorized_command=str(
                        request.inputs.get("authorized_command", "show")
                    ),
                    authorized_argument=_optional_text(
                        request.inputs.get("authorized_argument")
                    ),
                    lease_seconds=_bounded_int(
                        request.inputs.get("lease_seconds", 300), 1, 86_400
                    ),
                    max_requests_per_second=_number(
                        request.inputs.get("max_requests_per_second", 100.0)
                    ),
                    max_connections=_bounded_int(
                        request.inputs.get("max_connections", 8), 1, 1_000
                    ),
                    max_sessions_per_connection=_bounded_int(
                        request.inputs.get("max_sessions_per_connection", 16), 1, 1_000
                    ),
                    idle_timeout_seconds=_number(
                        request.inputs.get("idle_timeout_seconds", 30.0)
                    ),
                    response_delay_ms=_number(
                        request.inputs.get("response_delay_ms", 0.0)
                    ),
                    drop_every_n=_bounded_int(
                        request.inputs.get("drop_every_n", 0), 0, 100_000
                    ),
                    disconnect_every_n=_bounded_int(
                        request.inputs.get("disconnect_every_n", 0), 0, 100_000
                    ),
                    lab_opt_in=True,
                )
                return _service_outcome(result)
            if request.action == "tacacs.server.stop":
                return _service_outcome(
                    await asyncio.to_thread(self._tacacs.stop_server, _target(request))
                )
            if request.action == "tacacs.generate":
                receipt = await asyncio.to_thread(
                    self._tacacs.run_generator,
                    project_id=self._project_id(request),
                    destination_port=_bounded_int(
                        request.inputs.get("destination_port"), 1, 65_535
                    ),
                    credential_ref_id=_text(request.inputs, "credential_ref_id"),
                    action=str(request.inputs.get("action", "authentication")),
                    username=_text(request.inputs, "username"),
                    password=_optional_text(request.inputs.get("password")),
                    otp=_optional_text(request.inputs.get("otp")),
                    auth_type=str(request.inputs.get("auth_type", "ascii")),
                    command=str(request.inputs.get("command", "show")),
                    command_argument=_optional_text(
                        request.inputs.get("command_argument")
                    ),
                    accounting_event=str(request.inputs.get("accounting_event", "start")),
                    task_id=str(request.inputs.get("task_id", "scenario-task")),
                    count=_bounded_int(request.inputs.get("count", 1), 1, 100),
                    sessions_per_second=_number(
                        request.inputs.get("sessions_per_second", 10.0)
                    ),
                    timeout_seconds=_number(request.inputs.get("timeout_seconds", 1.0)),
                    seed=_input_seed(request),
                    single_connection=_boolean(
                        request.inputs.get("single_connection", True)
                    ),
                    lab_opt_in=True,
                )
                return _receipt_outcome(receipt)
            return ActionOutcome(
                state=StepState.ERROR,
                reason_code="ACTION_ADAPTER_MISSING",
                error_code="ACTION_ADAPTER_MISSING",
            )
        except WorkbenchServiceError as error:
            return ActionOutcome(
                state=StepState.ERROR,
                reason_code=error.code,
                error_code=error.code,
            )
        except (TypeError, ValueError, KeyError) as error:
            return ActionOutcome(
                state=StepState.ERROR,
                reason_code="ACTION_INPUT_INVALID",
                error_code=type(error).__name__.upper(),
            )

    def _project_id(self, request: ActionRequest) -> str:
        getter = getattr(self._states, "get_run", None)
        run = getter(request.run_id) if callable(getter) else None
        if run is None:
            raise ValueError("run project is unavailable")
        return str(run.project_id)


class ScenarioWorkbenchService:
    """Bind immutable Scenario versions to local approvals and the durable runner."""

    def __init__(
        self,
        inventory: ProjectDeviceService,
        states: RunStateService,
        evidence: EvidenceService,
        repository: Repository,
        *,
        cli: CliWorkbenchService,
        snmp: SnmpWorkbenchService,
        netconf: NetconfWorkbenchService,
        syslog: SyslogWorkbenchService,
        file_transfer: FileTransferWorkbenchService,
        flow: FlowWorkbenchService,
        ntp: NtpWorkbenchService,
        radius: RadiusWorkbenchService,
        tacacs: TacacsWorkbenchService,
    ) -> None:
        self._inventory = inventory
        self._states = states
        self._evidence = evidence
        self._repository = repository
        self._actions = _action_registrations()
        adapter = _ProtocolActionAdapter(
            cli,
            snmp,
            netconf,
            syslog,
            file_transfer,
            flow,
            ntp,
            radius,
            tacacs,
            states,
        )
        self._adapters = {name: adapter for name in self._actions}
        self._runner = ScenarioRunner(
            states,
            evidence,
            adapters=self._adapters,
        )
        self._prepared: dict[str, _PreparedScenario] = {}
        self._jobs_lock = threading.Lock()
        self._jobs_by_run: dict[str, _ScenarioJob] = {}
        self._exports_lock = threading.Lock()
        self._exports: dict[str, _EvidenceExportJob] = {}

    def action_catalog(self) -> tuple[dict[str, object], ...]:
        return tuple(
            {
                "action": item.action,
                "safety_classes": sorted(value.value for value in item.safety_classes),
                "idempotent": item.idempotent,
                **_ACTION_HELP[item.action],
            }
            for item in self._actions.values()
        )

    def validate(self, source: str) -> dict[str, object]:
        try:
            parsed, definition = self._compile(source)
        except ScenarioValidationError as error:
            raise WorkbenchServiceError(
                error.code,
                f"{error} ({error.path})",
                status=422,
            ) from error
        return {
            "valid": True,
            "scenario_id": definition.scenario_id,
            "name": definition.name,
            "schema_version": definition.schema_version,
            "source_sha256": parsed.sha256,
            "run_timeout_ms": definition.run_timeout_ms,
            "total_steps": definition.total_steps,
            "declared_safety_classes": sorted(
                item.value for item in definition.declared_safety_classes
            ),
            "derived_safety_classes": sorted(
                item.value for item in definition.derived_safety_classes
            ),
            "approval_required": scenario_requires_approval(
                definition.derived_safety_classes
            ),
            "tree": _definition_tree(definition),
            "canonical_yaml": parsed.canonical_yaml,
        }

    def preflight(
        self,
        *,
        project_id: str,
        source: str,
        parameters: Mapping[str, object],
        actor: str,
        seed: int,
    ) -> dict[str, object]:
        inventory = self._inventory.get_project_inventory(project_id)
        if inventory is None:
            raise WorkbenchServiceError("PROJECT_NOT_FOUND", "프로젝트를 찾을 수 없습니다.", status=404)
        validation = self.validate(source)
        parsed, definition = self._compile(source)
        version = self._evidence.save_scenario_version(
            SaveScenarioVersion(
                project_id=project_id,
                scenario_id=new_uuid7(),
                schema_version=definition.schema_version,
                canonical_yaml=parsed.canonical_yaml,
                created_by=actor,
            )
        )
        inventory_snapshot = _inventory_snapshot(inventory)
        parameter_snapshot = _mapping(parameters, "parameters")
        snapshot = create_execution_snapshot(
            definition,
            scenario_version_id=version.id,
            scenario_hash=version.sha256,
            seed=seed,
            parameters=parameter_snapshot,
            inventory=inventory_snapshot,
            effective_config={},
        )
        context = ScenarioApprovalContext(
            scenario_hash=version.sha256,
            parameter_hash=snapshot.parameter_hash,
            inventory_hash=snapshot.inventory_hash,
            policy_hash=_POLICY_HASH,
            fixture_hash=_FIXTURE_HASH,
            safety_classes=definition.derived_safety_classes,
        )
        now = time.time_ns()
        prepared = _PreparedScenario(
            id=new_uuid7(),
            project_id=project_id,
            actor=actor,
            definition=definition,
            scenario_version_id=version.id,
            scenario_hash=version.sha256,
            parameters=parameter_snapshot,
            inventory_snapshot=inventory_snapshot,
            context=context,
            created_at_ns=now,
            expires_at_ns=now + _APPROVAL_TTL_NS,
        )
        self._prepared[prepared.id] = prepared
        return {
            **validation,
            "preflight_id": prepared.id,
            "scenario_version_id": version.id,
            "scenario_hash": version.sha256,
            "parameter_hash": snapshot.parameter_hash,
            "inventory_hash": snapshot.inventory_hash,
            "policy_hash": _POLICY_HASH,
            "fixture_hash": _FIXTURE_HASH,
            "seed": seed,
            "expires_at_ns": prepared.expires_at_ns,
            "ready": True,
        }

    def approve(self, preflight_id: str, *, approver: str) -> dict[str, object]:
        prepared = self._prepared_scenario(preflight_id)
        now = time.time_ns()
        if now >= prepared.expires_at_ns:
            raise WorkbenchServiceError(
                "SCENARIO_PREFLIGHT_EXPIRED",
                "시나리오 사전 확인이 만료되었습니다.",
                status=409,
            )
        prepared.approval = issue_scenario_approval(
            prepared.context,
            approver=approver,
            issued_at_ns=now,
            expires_at_ns=prepared.expires_at_ns,
        )
        return {
            "preflight_id": prepared.id,
            "binding_hash": prepared.approval.binding_hash,
            "approver": prepared.approval.approver,
            "issued_at_ns": prepared.approval.issued_at_ns,
            "expires_at_ns": prepared.approval.expires_at_ns,
        }

    def execute(self, preflight_id: str, *, actor: str, seed: int) -> dict[str, object]:
        prepared, command = self._execution_request(preflight_id, actor=actor, seed=seed)
        try:
            result = asyncio.run(self._runner.run(prepared.definition, command))
        except Exception as error:
            code = str(getattr(error, "code", "SCENARIO_EXECUTION_FAILED"))
            raise WorkbenchServiceError(code, str(error), status=409) from error
        return _execution_json(result)

    def start_execution(
        self,
        preflight_id: str,
        *,
        actor: str,
        seed: int,
    ) -> dict[str, object]:
        prepared, command = self._execution_request(preflight_id, actor=actor, seed=seed)
        job = _ScenarioJob(preflight_id=preflight_id)

        def run_started(record: object) -> None:
            job.run_id = str(record.id)
            with self._jobs_lock:
                self._jobs_by_run[job.run_id] = job
            job.ready.set()

        def execute_job() -> None:
            runner = ScenarioRunner(
                self._states,
                self._evidence,
                adapters=self._adapters,
                run_started=run_started,
                cancel_requested=lambda _run_id: job.cancel.is_set(),
            )
            try:
                result = asyncio.run(runner.run(prepared.definition, command))
                job.result = _execution_json(result)
                if job.run_id is None:
                    run_started(result.run)
            except Exception as error:
                code = str(getattr(error, "code", "SCENARIO_EXECUTION_FAILED"))
                job.error = WorkbenchServiceError(code, str(error), status=409)
            finally:
                job.ready.set()

        job.thread = threading.Thread(
            target=execute_job,
            name=f"scenario-{preflight_id[:8]}",
            daemon=True,
        )
        job.thread.start()
        if not job.ready.wait(timeout=5.0):
            job.cancel.set()
            raise WorkbenchServiceError(
                "SCENARIO_START_TIMEOUT",
                "시나리오 실행 식별자를 제한 시간 안에 만들지 못했습니다.",
                status=503,
            )
        if job.error is not None:
            raise job.error
        if job.run_id is None:
            raise WorkbenchServiceError(
                "SCENARIO_START_FAILED",
                "시나리오 실행 식별자를 만들지 못했습니다.",
                status=409,
            )
        return {"accepted": True, "run": _run_json(self._get_run(job.run_id))}

    def request_cancel(
        self,
        run_id: str,
        *,
        expected_state_version: int,
        reason_code: str,
    ) -> dict[str, object]:
        with self._jobs_lock:
            job = self._jobs_by_run.get(run_id)
        current = self._get_run(run_id)
        terminal = {
            RunState.PASSED,
            RunState.FAILED,
            RunState.INCONCLUSIVE,
            RunState.ERROR,
            RunState.CANCELLED,
            RunState.ABORTED,
            RunState.ABORTED_ENGINE_CRASH,
        }
        state = RunState(current.state)
        if state in terminal or state is RunState.CANCELLING:
            return _run_json(current)
        if job is None:
            raise WorkbenchServiceError(
                "SCENARIO_RUN_NOT_ACTIVE",
                "이 실행은 현재 프로세스의 활성 시나리오 작업이 아닙니다.",
                status=409,
            )
        if current.state_version != expected_state_version:
            raise WorkbenchServiceError(
                "RUN_STATE_VERSION_CONFLICT",
                "실행 상태가 이미 변경되었습니다. 목록을 새로 고친 뒤 다시 시도하세요.",
                status=409,
            )
        updated = self._states.transition_run(
            TransitionRun(
                run_id=current.id,
                expected_state=state,
                expected_state_version=current.state_version,
                next_state=RunState.CANCELLING,
                idempotency_key=f"scenario:{current.id}:cancel:{current.state_version}",
                reason_code=reason_code or "GUI_CANCEL_REQUESTED",
            )
        ).run
        job.cancel.set()
        return _run_json(updated)

    def create_export(self, run_id: str) -> dict[str, object]:
        run = self._get_run(run_id)
        if RunState(run.state) not in {
            RunState.PASSED,
            RunState.FAILED,
            RunState.INCONCLUSIVE,
            RunState.ERROR,
            RunState.CANCELLED,
            RunState.ABORTED,
            RunState.ABORTED_ENGINE_CRASH,
        }:
            raise WorkbenchServiceError(
                "EVIDENCE_RUN_NOT_TERMINAL",
                "종료된 Run만 증적 번들로 내보낼 수 있습니다.",
                status=409,
            )
        manifest = self._wait_for_manifest(run_id)
        verification = self._evidence.verify_manifest(run_id)
        if not verification.valid:
            raise WorkbenchServiceError(
                "EVIDENCE_MANIFEST_INVALID",
                ", ".join(verification.issues),
                status=409,
            )
        try:
            bundle = create_evidence_bundle(
                manifest=manifest,
                verdict={
                    "manifest_sha256": manifest.manifest_sha256,
                    "run_id": run_id,
                    "schema_version": "evidence-verdict/v1",
                    "verdict": run.state,
                },
                artifacts=(),
            )
            independent = verify_evidence_bundle(
                bundle.content,
                expected_run_id=run_id,
            )
        except Exception as error:
            code = str(getattr(error, "code", "EVIDENCE_BUNDLE_FAILED"))
            raise WorkbenchServiceError(code, str(error), status=409) from error
        if not independent.valid:
            raise WorkbenchServiceError(
                "EVIDENCE_BUNDLE_INVALID",
                ", ".join(independent.issues),
                status=409,
            )
        job = _EvidenceExportJob(
            id=new_uuid7(),
            run_id=run_id,
            filename=f"netverify-run-{run_id}.zip",
            content=bundle.content,
            sha256=bundle.sha256,
            index=dict(bundle.index),
            created_at_ns=time.time_ns(),
        )
        with self._exports_lock:
            if len(self._exports) >= _MAX_EXPORT_JOBS:
                oldest = min(self._exports.values(), key=lambda item: item.created_at_ns)
                self._exports.pop(oldest.id, None)
            self._exports[job.id] = job
        return _export_json(job)

    def verify_evidence(self, run_id: str) -> dict[str, object]:
        manifest = self._wait_for_manifest(run_id)
        verification = self._evidence.verify_manifest(run_id)
        return {
            "manifest": {
                "committed_at_ns": manifest.committed_at_ns,
                "generation": manifest.generation,
                "id": manifest.id,
                "manifest": json.loads(manifest.manifest_json),
                "manifest_sha256": manifest.manifest_sha256,
                "run_id": manifest.run_id,
                "schema_version": manifest.schema_version,
            },
            "verification": {
                "issues": list(verification.issues),
                "valid": verification.valid,
            },
        }

    def get_export(self, export_id: str) -> dict[str, object]:
        return _export_json(self._export_job(export_id))

    def export_content(self, export_id: str) -> tuple[bytes, dict[str, object]]:
        job = self._export_job(export_id)
        return job.content, _export_json(job)

    def _export_job(self, export_id: str) -> _EvidenceExportJob:
        with self._exports_lock:
            job = self._exports.get(export_id)
        if job is None:
            raise WorkbenchServiceError(
                "EVIDENCE_EXPORT_NOT_FOUND",
                "증적 내보내기 작업을 찾을 수 없습니다.",
                status=404,
            )
        return job

    def _wait_for_manifest(self, run_id: str):
        deadline = time.monotonic() + 2.0
        while True:
            manifest = self._evidence.get_manifest(run_id)
            if manifest is not None:
                return manifest
            if time.monotonic() >= deadline:
                raise WorkbenchServiceError(
                    "EVIDENCE_NOT_READY",
                    "Run은 종료됐지만 증적 manifest가 아직 준비되지 않았습니다.",
                    status=409,
                )
            time.sleep(0.025)

    def close(self, *, timeout_seconds: float = 10.0) -> None:
        with self._jobs_lock:
            jobs = tuple({id(job): job for job in self._jobs_by_run.values()}.values())
        for job in jobs:
            if job.thread is not None and job.thread.is_alive():
                job.cancel.set()
        deadline = time.monotonic() + timeout_seconds
        for job in jobs:
            if job.thread is None or not job.thread.is_alive():
                continue
            job.thread.join(max(0.0, deadline - time.monotonic()))
        if any(job.thread is not None and job.thread.is_alive() for job in jobs):
            raise WorkbenchServiceError(
                "SCENARIO_JOBS_ACTIVE",
                "시나리오 백그라운드 작업이 아직 종료되지 않았습니다.",
                status=409,
            )

    def _execution_request(
        self,
        preflight_id: str,
        *,
        actor: str,
        seed: int,
    ) -> tuple[_PreparedScenario, RunScenario]:
        prepared = self._prepared_scenario(preflight_id)
        if seed != _bounded_int(seed, -(2**63), 2**63 - 1):
            raise WorkbenchServiceError("SCENARIO_SEED_INVALID", "seed가 올바르지 않습니다.")
        if scenario_requires_approval(prepared.definition.derived_safety_classes):
            if prepared.approval is None:
                raise WorkbenchServiceError(
                    "SCENARIO_APPROVAL_REQUIRED",
                    "위험 작업 실행 전에 해시 결합 승인이 필요합니다.",
                    status=409,
                )
            if time.time_ns() >= prepared.approval.expires_at_ns:
                raise WorkbenchServiceError(
                    "SCENARIO_APPROVAL_EXPIRED",
                    "시나리오 승인이 만료되었습니다.",
                    status=409,
                )
        return prepared, RunScenario(
            project_id=prepared.project_id,
            scenario_version_id=prepared.scenario_version_id,
            test_case_id=prepared.definition.scenario_id,
            actor=actor,
            seed=seed,
            parameters=prepared.parameters,
            inventory_snapshot=prepared.inventory_snapshot,
            policy_hash=_POLICY_HASH,
            fixture_hash=_FIXTURE_HASH,
            approval=prepared.approval,
        )

    def _get_run(self, run_id: str):
        getter = getattr(self._states, "get_run", None)
        current = getter(run_id) if callable(getter) else None
        if current is None:
            raise WorkbenchServiceError(
                "RUN_NOT_FOUND",
                "실행 기록을 찾을 수 없습니다.",
                status=404,
            )
        return current

    def list_versions(self, project_id: str) -> tuple[dict[str, object], ...]:
        return tuple(
            {
                "id": item.id,
                "scenario_id": item.scenario_id,
                "schema_version": item.schema_version,
                "sha256": item.sha256,
                "created_by": item.created_by,
                "created_at_ns": item.created_at_ns,
            }
            for item in self._repository.list_scenario_versions(project_id)
        )

    def _compile(self, source: str):
        if not isinstance(source, str) or not source.strip():
            raise WorkbenchServiceError("SCENARIO_SOURCE_REQUIRED", "시나리오 YAML을 입력하세요.")
        return parse_and_compile_scenario(
            source,
            actions=self._actions,
            capability_verdicts={},
        )

    def _prepared_scenario(self, preflight_id: str) -> _PreparedScenario:
        try:
            return self._prepared[preflight_id]
        except KeyError as error:
            raise WorkbenchServiceError(
                "SCENARIO_PREFLIGHT_NOT_FOUND",
                "시나리오 사전 확인을 찾을 수 없습니다.",
                status=404,
            ) from error


def _action_registrations() -> dict[str, ActionRegistration]:
    read_only = frozenset({SafetyClass.READ_ONLY})
    config = frozenset({SafetyClass.CONFIGURATION_CHANGE})
    legacy_config = frozenset(
        {SafetyClass.CONFIGURATION_CHANGE, SafetyClass.LEGACY_PROTOCOL}
    )
    listener = frozenset({SafetyClass.EXTERNAL_LISTENER})
    legacy_listener = frozenset(
        {SafetyClass.EXTERNAL_LISTENER, SafetyClass.LEGACY_PROTOCOL}
    )
    test_traffic = frozenset({SafetyClass.TEST_TRAFFIC})
    file_mutation = frozenset(
        {
            SafetyClass.FILE_MUTATION,
            SafetyClass.LEGACY_PROTOCOL,
            SafetyClass.TEST_TRAFFIC,
        }
    )
    aaa_listener = frozenset(
        {
            SafetyClass.AAA_DECISION,
            SafetyClass.EXTERNAL_LISTENER,
            SafetyClass.LEGACY_PROTOCOL,
        }
    )
    aaa_traffic = frozenset(
        {
            SafetyClass.AAA_DECISION,
            SafetyClass.TEST_TRAFFIC,
            SafetyClass.LEGACY_PROTOCOL,
        }
    )
    aaa_change = frozenset(
        {
            SafetyClass.AAA_DECISION,
            SafetyClass.CONFIGURATION_CHANGE,
            SafetyClass.TEST_TRAFFIC,
            SafetyClass.LEGACY_PROTOCOL,
        }
    )
    registrations = (
        ActionRegistration("core.pass", None, read_only),
        ActionRegistration("wait.delay", None, read_only),
        ActionRegistration("assert.equals", None, read_only),
        ActionRegistration("assert.contains", None, read_only),
        ActionRegistration("cli.execute", None, config, idempotent=False),
        ActionRegistration("snmp.get", None, read_only),
        ActionRegistration("snmp.walk", None, read_only),
        ActionRegistration("snmp.set", None, legacy_config, idempotent=False),
        ActionRegistration("netconf.get", None, read_only),
        ActionRegistration("netconf.get_config", None, read_only),
        ActionRegistration("netconf.edit_config", None, config, idempotent=False),
        ActionRegistration("syslog.listener.start", None, listener, idempotent=False),
        ActionRegistration("syslog.listener.stop", None, listener, idempotent=False),
        ActionRegistration("syslog.generate", None, test_traffic, idempotent=False),
        ActionRegistration("file.server.start", None, legacy_listener, idempotent=False),
        ActionRegistration("file.server.stop", None, legacy_listener, idempotent=False),
        ActionRegistration("file.transfer", None, file_mutation, idempotent=False),
        ActionRegistration("flow.collector.start", None, listener, idempotent=False),
        ActionRegistration("flow.collector.stop", None, listener, idempotent=False),
        ActionRegistration("flow.generate", None, test_traffic, idempotent=False),
        ActionRegistration("ntp.responder.start", None, listener, idempotent=False),
        ActionRegistration("ntp.responder.stop", None, listener, idempotent=False),
        ActionRegistration("ntp.query", None, read_only),
        ActionRegistration("radius.server.start", None, aaa_listener, idempotent=False),
        ActionRegistration("radius.server.stop", None, aaa_listener, idempotent=False),
        ActionRegistration("radius.peer.start", None, aaa_listener, idempotent=False),
        ActionRegistration("radius.peer.stop", None, aaa_listener, idempotent=False),
        ActionRegistration("radius.nas", None, aaa_traffic, idempotent=False),
        ActionRegistration("radius.coa", None, aaa_change, idempotent=False),
        ActionRegistration("tacacs.server.start", None, aaa_listener, idempotent=False),
        ActionRegistration("tacacs.server.stop", None, aaa_listener, idempotent=False),
        ActionRegistration("tacacs.generate", None, aaa_traffic, idempotent=False),
    )
    return {item.action: item for item in registrations}


def _inventory_snapshot(inventory: object) -> dict[str, object]:
    devices = []
    for item in getattr(inventory, "devices", ()):
        device = item.device
        devices.append(
            {
                "id": device.id,
                "name": device.name,
                "mgmt_host": device.mgmt_host,
                "vendor": device.vendor,
                "product": device.product,
                "os": device.os,
                "release": device.release,
                "endpoints": [
                    {
                        "id": endpoint.id,
                        "protocol": endpoint.protocol,
                        "role": endpoint.role,
                        "host": endpoint.host,
                        "port": endpoint.port,
                        "transport": endpoint.transport,
                    }
                    for endpoint in item.endpoints
                ],
            }
        )
    return {"devices": devices}


def _definition_tree(definition: ScenarioDefinition) -> dict[str, object]:
    def node(step: object) -> dict[str, object]:
        return {
            "id": step.key,
            "action": step.action,
            "target": step.target,
            "safety_classes": sorted(item.value for item in step.safety_classes),
            "children": [node(child) for child in (*step.children, *step.alternate_children)],
        }

    return {
        group: [node(step) for step in getattr(definition, group)]
        for group in ("setup", "steps", "assertions", "cleanup")
    }


def _export_json(job: _EvidenceExportJob) -> dict[str, object]:
    artifacts = job.index.get("artifacts", [])
    return {
        "id": job.id,
        "run_id": job.run_id,
        "state": "COMPLETED",
        "filename": job.filename,
        "media_type": "application/zip",
        "size_bytes": len(job.content),
        "sha256": job.sha256,
        "bundle_policy": job.index.get("bundle_policy"),
        "artifact_count": len(artifacts) if isinstance(artifacts, list) else 0,
        "created_at_ns": job.created_at_ns,
        "download_path": f"/v1/exports/{job.id}/content",
        "index": dict(job.index),
        "verification": {"valid": True, "issues": []},
    }


def _run_json(record: object) -> dict[str, object]:
    return {
        "id": record.id,
        "project_id": record.project_id,
        "scenario_version_id": record.scenario_version_id,
        "state": record.state,
        "state_version": record.state_version,
        "seed": record.seed,
        "terminal_reason_code": record.terminal_reason_code,
        "started_at_ns": record.started_at_ns,
        "ended_at_ns": record.ended_at_ns,
        "cleanup_status": record.cleanup_status,
        "approval_binding_hash": record.approval_binding_hash,
    }


def _execution_json(result: object) -> dict[str, object]:
    return {
        "run": _run_json(result.run),
        "steps": [_step_json(item) for item in result.steps],
        "manifest": {
            "id": result.manifest.id,
            "run_id": result.manifest.run_id,
            "sha256": result.manifest.manifest_sha256,
            "committed_at_ns": result.manifest.committed_at_ns,
        },
    }


def _step_json(record: object) -> dict[str, object]:
    return {
        "id": record.id,
        "run_id": record.run_id,
        "parent_id": record.parent_id,
        "step_key": record.step_key,
        "action": record.action,
        "state": record.state,
        "state_version": record.state_version,
        "reason_code": record.reason_code,
        "attempts": record.attempts,
    }


def _receipt_outcome(receipt: Mapping[str, object]) -> ActionOutcome:
    status = str(receipt.get("status", "PASSED")).upper()
    passed = status == "PASSED"
    return ActionOutcome(
        state=StepState.PASSED if passed else StepState.FAILED,
        reason_code="PROTOCOL_ACTION_COMPLETED" if passed else "PROTOCOL_ACTION_FAILED",
        outputs={
            **json.loads(canonical_json(dict(receipt))),
            "receipt": json.loads(canonical_json(dict(receipt))),
        },
    )


def _service_outcome(result: Mapping[str, object]) -> ActionOutcome:
    return ActionOutcome(
        state=StepState.PASSED,
        reason_code="RESOURCE_ACTION_COMPLETED",
        outputs=json.loads(canonical_json(dict(result))),
    )


def _passed(outputs: Mapping[str, object]) -> ActionOutcome:
    return ActionOutcome(
        state=StepState.PASSED,
        reason_code="ACTION_COMPLETED",
        outputs=dict(outputs),
    )


def _target(request: ActionRequest) -> str:
    value = request.target or request.inputs.get("endpoint_id")
    if not isinstance(value, str) or not value.strip():
        raise ValueError("target or endpoint_id is required")
    return value.strip()


def _text(values: Mapping[str, object], key: str) -> str:
    value = values.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{key} is required")
    return value.strip()


def _bounded_int(value: object, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise ValueError("integer is outside the allowed range")
    return value


def _optional_int(value: object) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("optional integer is invalid")
    return value


def _number(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ValueError("number is required")
    return float(value)


def _boolean(value: object) -> bool:
    if not isinstance(value, bool):
        raise ValueError("boolean is required")
    return value


def _optional_text(value: object) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError("text value is invalid")
    return value


def _string_tuple(value: object) -> tuple[str, ...]:
    if not isinstance(value, list | tuple) or not value:
        raise ValueError("non-empty string list is required")
    result = tuple(item for item in value if isinstance(item, str) and item)
    if len(result) != len(value):
        raise ValueError("string list contains an invalid value")
    return result


def _input_seed(request: ActionRequest) -> int:
    return _bounded_int(request.inputs.get("seed", request.seed), 0, 2**63 - 1)


def _mapping(value: Mapping[str, object], label: str) -> dict[str, object]:
    if not isinstance(value, Mapping):
        raise WorkbenchServiceError("SCENARIO_INPUT_INVALID", f"{label}는 JSON 객체여야 합니다.")
    try:
        loaded = json.loads(canonical_json(dict(value)))
    except (TypeError, ValueError) as error:
        raise WorkbenchServiceError(
            "SCENARIO_INPUT_INVALID", f"{label}에 JSON이 아닌 값이 있습니다."
        ) from error
    return loaded
