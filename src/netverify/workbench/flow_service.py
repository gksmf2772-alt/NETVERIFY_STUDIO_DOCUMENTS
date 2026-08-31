"""Product-facing loopback NetFlow v5/v9 and IPFIX collection workflows."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import os
import threading
import time
from collections.abc import Coroutine
from concurrent.futures import Future
from dataclasses import asdict, dataclass
from enum import Enum
from pathlib import Path
from typing import Any

from netverify.engine import ProjectDeviceService
from netverify.flow import (
    FlowDestination,
    FlowFixturePlan,
    FlowGenerator,
    FlowGeneratorError,
    FlowReplayMode,
    FlowReplayPolicy,
    FlowReplaySchedule,
    FlowWireProtocol,
    IpfixCollector,
    IpfixProcessResult,
    NetFlowV5Collector,
    NetFlowV5CollectorEvent,
    NetFlowV9Collector,
    NetFlowV9ProcessResult,
    PcapNgError,
    PcapNgOfflineReplay,
    PcapOfflineReplayResult,
)
from netverify.security import (
    EvidenceProtectionService,
    SecretAccessGrant,
    SecretAccessPurpose,
)
from netverify.storage import (
    BulkObservation,
    BulkObservationStore,
    canonical_json,
    new_uuid7,
)

from .netconf_service import WorkbenchServiceError

_RECEIPT_SCHEMA = "flow-workbench-receipt/v1"
_EVIDENCE_SCHEMA = "flow-workbench-evidence/v1"
_OBSERVATION_SCHEMA = 1
_MAX_OBSERVATIONS = 500
_MAX_RECEIPTS = 10_000
_MAX_PCAP_ANALYSES = 2
_MAX_PCAP_PAGE_SIZE = 500


class _AsyncRuntime:
    def __init__(self) -> None:
        self._ready = threading.Event()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread = threading.Thread(
            target=self._run,
            name="netverify-flow-runtime",
            daemon=True,
        )
        self._thread.start()
        if not self._ready.wait(timeout=5):
            raise RuntimeError("Flow async runtime did not start")

    def submit(self, operation: Coroutine[Any, Any, Any], *, timeout: float = 45.0) -> Any:
        loop = self._loop
        if loop is None or not loop.is_running():
            operation.close()
            raise RuntimeError("Flow async runtime is not running")
        future: Future[Any] = asyncio.run_coroutine_threadsafe(operation, loop)
        return future.result(timeout=timeout)

    def close(self) -> None:
        loop = self._loop
        if loop is None:
            return
        loop.call_soon_threadsafe(loop.stop)
        self._thread.join(timeout=5)
        self._loop = None

    def _run(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop
        self._ready.set()
        try:
            loop.run_forever()
        finally:
            pending = asyncio.all_tasks(loop)
            for task in pending:
                task.cancel()
            if pending:
                loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
            loop.close()


class _ReceiptStore:
    def __init__(self, root: Path) -> None:
        self._root = root.resolve()
        self._root.mkdir(parents=True, exist_ok=True)

    def save(self, receipt: dict[str, object]) -> None:
        receipt_id = _text(receipt.get("receipt_id"), "receipt_id")
        path = self._path(receipt_id)
        temporary = path.with_name(f"{path.name}.{os.getpid()}.partial")
        temporary.write_bytes(_canonical_json(receipt))
        os.replace(temporary, path)

    def get(self, receipt_id: str) -> dict[str, Any]:
        try:
            payload = json.loads(self._path(receipt_id).read_text(encoding="utf-8"))
        except FileNotFoundError as cause:
            raise WorkbenchServiceError(
                "FLOW_RECEIPT_NOT_FOUND", "Flow 실행 기록을 찾을 수 없습니다.", status=404
            ) from cause
        except (OSError, UnicodeError, json.JSONDecodeError) as cause:
            raise WorkbenchServiceError(
                "FLOW_RECEIPT_INVALID", "Flow 실행 기록을 읽을 수 없습니다."
            ) from cause
        if not isinstance(payload, dict) or payload.get("schema_version") != _RECEIPT_SCHEMA:
            raise WorkbenchServiceError(
                "FLOW_RECEIPT_INVALID", "Flow 실행 기록 형식이 올바르지 않습니다."
            )
        return payload

    def list(self, project_id: str | None) -> tuple[dict[str, Any], ...]:
        records: list[dict[str, Any]] = []
        for path in self._root.glob("*.json"):
            if len(records) >= _MAX_RECEIPTS:
                break
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, UnicodeError, json.JSONDecodeError):
                continue
            if not isinstance(payload, dict) or payload.get("schema_version") != _RECEIPT_SCHEMA:
                continue
            if project_id is None or payload.get("project_id") == project_id:
                records.append(payload)
        records.sort(key=lambda item: int(item.get("ended_at_ns", 0)), reverse=True)
        return tuple(records)

    def _path(self, receipt_id: str) -> Path:
        if not receipt_id or any(character not in "0123456789abcdef-" for character in receipt_id):
            raise WorkbenchServiceError(
                "FLOW_RECEIPT_ID_INVALID", "Flow 실행 기록 ID가 올바르지 않습니다."
            )
        path = (self._root / f"{receipt_id}.json").resolve()
        if path.parent != self._root:
            raise WorkbenchServiceError(
                "FLOW_RECEIPT_ID_INVALID", "Flow 실행 기록 경로가 올바르지 않습니다."
            )
        return path


FlowCollector = NetFlowV5Collector | NetFlowV9Collector | IpfixCollector
FlowResult = NetFlowV5CollectorEvent | NetFlowV9ProcessResult | IpfixProcessResult


@dataclass(slots=True)
class _Collector:
    collector_id: str
    project_id: str
    protocol: str
    host: str
    port: int
    started_at_ns: int
    collector: FlowCollector
    stop_event: asyncio.Event
    drain_task: asyncio.Task[None]


@dataclass(frozen=True, slots=True)
class _PcapAnalysis:
    analysis_id: str
    project_id: str
    file_path: str
    file_name: str
    started_at_ns: int
    ended_at_ns: int
    result: PcapOfflineReplayResult


class FlowWorkbenchService:
    """Own loopback collectors, durable normalized observations, and fixture replay."""

    def __init__(
        self,
        inventory: ProjectDeviceService,
        store: BulkObservationStore,
        protection: EvidenceProtectionService,
        receipts_root: Path,
    ) -> None:
        if not isinstance(store, BulkObservationStore):
            raise TypeError("store must implement BulkObservationStore")
        self._inventory = inventory
        self._store = store
        self._protection = protection
        self._receipts = _ReceiptStore(receipts_root)
        self._async = _AsyncRuntime()
        self._collectors: dict[str, _Collector] = {}
        self._pcap_analyses: dict[str, _PcapAnalysis] = {}
        self._closed = False

    def start_collector(
        self, *, project_id: str, protocol: str, bind_host: str, port: int, lab_opt_in: bool
    ) -> dict[str, object]:
        self._require_open()
        self._project(project_id)
        selected = _protocol(protocol)
        if not lab_opt_in:
            raise WorkbenchServiceError(
                "FLOW_LAB_OPT_IN_REQUIRED",
                "Flow collector 시작에는 Lab 대상 동의가 필요합니다.",
            )
        bind_host = _collector_bind_host(bind_host)
        if not 0 <= port <= 65_535:
            raise WorkbenchServiceError("FLOW_PORT_INVALID", "Flow 수신 포트가 올바르지 않습니다.")
        try:
            return self._async.submit(
                self._start_collector_async(
                    project_id=project_id,
                    protocol=selected,
                    bind_host=bind_host,
                    port=port,
                )
            )
        except WorkbenchServiceError:
            raise
        except Exception as cause:
            if isinstance(cause, OSError):
                raise WorkbenchServiceError(
                    "FLOW_BIND_ADDRESS_UNAVAILABLE",
                    f"{bind_host}:{port}은(는) 이 PC에서 사용할 수 없는 수신 주소입니다. "
                    "장비 IP가 아니라 0.0.0.0 또는 이 PC의 VPN/Lab NIC 주소를 입력하세요.",
                    status=422,
                ) from cause
            raise WorkbenchServiceError(
                "FLOW_COLLECTOR_START_FAILED", "Flow collector를 시작하지 못했습니다.", status=502
            ) from cause

    async def _start_collector_async(
        self, *, project_id: str, protocol: str, bind_host: str, port: int
    ) -> dict[str, object]:
        collector_id = new_uuid7()
        if protocol == "netflow-v5":
            collector: FlowCollector = await NetFlowV5Collector.start(
                collector_id, host=bind_host, port=port
            )
        elif protocol == "netflow-v9":
            collector = await NetFlowV9Collector.start(collector_id, host=bind_host, port=port)
        else:
            collector = await IpfixCollector.start(collector_id, host=bind_host, port=port)
        host, bound_port = collector.local_address
        stop_event = asyncio.Event()
        placeholder = asyncio.create_task(asyncio.sleep(0))
        record = _Collector(
            collector_id,
            project_id,
            protocol,
            host,
            bound_port,
            time.time_ns(),
            collector,
            stop_event,
            placeholder,
        )
        record.drain_task = asyncio.create_task(
            self._drain(record), name=f"flow-drain-{collector_id}"
        )
        self._collectors[collector_id] = record
        return _collector_json(record)

    def list_collectors(self, project_id: str) -> tuple[dict[str, object], ...]:
        self._require_open()
        self._project(project_id)
        return self._async.submit(self._list_collectors_async(project_id))

    async def _list_collectors_async(self, project_id: str) -> tuple[dict[str, object], ...]:
        return tuple(
            _collector_json(item)
            for item in self._collectors.values()
            if item.project_id == project_id
        )

    def stop_collector(self, collector_id: str) -> dict[str, object]:
        self._require_open()
        try:
            return self._async.submit(
                self._stop_collector_async(_text(collector_id, "collector_id"))
            )
        except WorkbenchServiceError:
            raise
        except Exception as cause:
            raise WorkbenchServiceError(
                "FLOW_COLLECTOR_STOP_FAILED",
                "Flow collector를 완전히 중지하지 못했습니다.",
                status=502,
            ) from cause

    async def _stop_collector_async(self, collector_id: str) -> dict[str, object]:
        try:
            record = self._collectors.pop(collector_id)
        except KeyError as cause:
            raise WorkbenchServiceError(
                "FLOW_COLLECTOR_NOT_FOUND",
                "실행 중인 Flow collector를 찾을 수 없습니다.",
                status=404,
            ) from cause
        record.stop_event.set()
        await record.collector.close()
        await record.drain_task
        return {**_collector_json(record), "state": "STOPPED"}

    def list_observations(
        self,
        *,
        project_id: str,
        after_id: str | None = None,
        limit: int = 200,
    ) -> tuple[dict[str, object], ...]:
        self._require_open()
        self._project(project_id)
        if not 1 <= limit <= _MAX_OBSERVATIONS:
            raise WorkbenchServiceError(
                "FLOW_OBSERVATION_LIMIT_INVALID",
                f"Flow 관측 조회 제한은 1~{_MAX_OBSERVATIONS}입니다.",
            )
        return self._async.submit(
            self._list_observations_async(project_id, after_id=after_id, limit=limit)
        )

    def clear_observations(self, project_id: str) -> dict[str, object]:
        self._require_open()
        self._project(project_id)
        deleted_count = self._store.delete_observations(project_id, protocol="flow")
        return {"project_id": project_id, "deleted_count": deleted_count}

    async def _list_observations_async(
        self, project_id: str, *, after_id: str | None, limit: int
    ) -> tuple[dict[str, object], ...]:
        observations = self._store.list_observations(
            project_id,
            protocol="flow",
            after_id=after_id,
            limit=limit,
        )
        results: list[dict[str, object]] = []
        for observation in reversed(observations):
            try:
                payload = json.loads(observation.payload_json)
            except json.JSONDecodeError:
                continue
            if isinstance(payload, dict):
                results.append(
                    {
                        **payload,
                        "observation_id": observation.id,
                        "schema_version": observation.schema_version,
                    }
                )
        return tuple(results)

    def generate(
        self,
        *,
        collector_id: str,
        unit_count: int,
        records_per_unit: int,
        seed: int,
        initial_sequence: int,
        include_options: bool,
        include_redefinition: bool,
        include_reboot: bool,
        rate_per_second: float,
        lab_opt_in: bool,
    ) -> dict[str, object]:
        self._require_open()
        if not lab_opt_in:
            raise WorkbenchServiceError(
                "FLOW_LAB_OPT_IN_REQUIRED",
                "루프백 Flow fixture 전송에는 Lab 대상 동의가 필요합니다.",
            )
        if not 1 <= unit_count <= 1_000:
            raise WorkbenchServiceError(
                "FLOW_UNIT_COUNT_INVALID", "Flow wire unit 수는 1~1,000이어야 합니다."
            )
        if not 1 <= records_per_unit <= 30:
            raise WorkbenchServiceError(
                "FLOW_RECORD_COUNT_INVALID", "단위당 레코드 수는 1~30이어야 합니다."
            )
        if not 0.1 <= rate_per_second <= 1_000:
            raise WorkbenchServiceError(
                "FLOW_RATE_INVALID", "Flow 전송률은 0.1~1,000 unit/s여야 합니다."
            )
        try:
            generated = self._async.submit(
                self._generate_async(
                    collector_id=_text(collector_id, "collector_id"),
                    unit_count=unit_count,
                    records_per_unit=records_per_unit,
                    seed=seed,
                    initial_sequence=initial_sequence,
                    include_options=include_options,
                    include_redefinition=include_redefinition,
                    include_reboot=include_reboot,
                    rate_per_second=rate_per_second,
                ),
                timeout=35,
            )
        except WorkbenchServiceError:
            raise
        except Exception as cause:
            code = getattr(cause, "code", "FLOW_GENERATION_FAILED")
            raise WorkbenchServiceError(
                str(code), "Flow fixture 생성 또는 전송을 완료하지 못했습니다.", status=502
            ) from cause
        return self._commit_receipt(**generated)

    def analyze_pcapng(self, *, project_id: str, file_path: str) -> dict[str, object]:
        self._require_open()
        self._project(project_id)
        raw_path = _text(file_path, "file_path")
        try:
            path = Path(raw_path).expanduser().resolve(strict=True)
        except (OSError, RuntimeError) as cause:
            raise WorkbenchServiceError(
                "PCAPNG_FILE_NOT_FOUND", "선택한 PCAPNG 파일을 찾을 수 없습니다.", status=404
            ) from cause
        if not path.is_file():
            raise WorkbenchServiceError(
                "PCAPNG_FILE_INVALID", "PCAPNG 분석 대상은 일반 파일이어야 합니다."
            )
        analysis_id = new_uuid7()
        started_at_ns = time.time_ns()
        try:
            result = PcapNgOfflineReplay().ingest_file(path)
        except PcapNgError as cause:
            raise WorkbenchServiceError(cause.code, str(cause), status=422) from cause
        except OSError as cause:
            raise WorkbenchServiceError(
                "PCAPNG_FILE_READ_FAILED", "PCAPNG 파일을 읽을 수 없습니다.", status=422
            ) from cause
        ended_at_ns = time.time_ns()
        analysis = _PcapAnalysis(
            analysis_id,
            project_id,
            str(path),
            path.name,
            started_at_ns,
            ended_at_ns,
            result,
        )
        self._pcap_analyses[analysis_id] = analysis
        while len(self._pcap_analyses) > _MAX_PCAP_ANALYSES:
            oldest_id = next(iter(self._pcap_analyses))
            if oldest_id == analysis_id and len(self._pcap_analyses) > 1:
                oldest_id = next(
                    item for item in self._pcap_analyses if item != analysis_id
                )
            self._pcap_analyses.pop(oldest_id, None)
        summary = _pcap_analysis_json(analysis)
        return self._commit_receipt(
            project_id=project_id,
            protocol="pcapng-offline",
            endpoint=path.name,
            operation="offline-pcapng-replay",
            request={"file_path": str(path)},
            result=summary,
            started_at_ns=started_at_ns,
            ended_at_ns=ended_at_ns,
        )

    def get_pcap_analysis(self, analysis_id: str) -> dict[str, object]:
        self._require_open()
        return _pcap_analysis_json(self._pcap_analysis(analysis_id))

    def list_pcap_packets(
        self, *, analysis_id: str, offset: int, limit: int
    ) -> dict[str, object]:
        analysis = self._pcap_analysis(analysis_id)
        offset, limit = _pcap_page(offset, limit)
        total = len(analysis.result.packet_results)
        packet_by_index = {
            item.packet_index: item for item in analysis.result.packets
        }
        items: list[dict[str, object]] = []
        for item in analysis.result.packet_results[offset : offset + limit]:
            packet = packet_by_index.get(item.packet_index)
            items.append(
                {
                    "packet_index": item.packet_index,
                    "disposition": item.disposition.value,
                    "flow_version": item.flow_version,
                    "normalized_record_count": item.normalized_record_count,
                    "error_code": item.error_code,
                    "timestamp_ns": None if packet is None else packet.timestamp_ns,
                    "captured_length": None if packet is None else packet.captured_length,
                    "original_length": None if packet is None else packet.original_length,
                    "link_type": None if packet is None else packet.link_type,
                    "raw_packet_sha256": None
                    if packet is None
                    else packet.raw_packet_sha256,
                    "raw_block_sha256": None
                    if packet is None
                    else packet.raw_block_sha256,
                }
            )
        return _pcap_page_json(items, offset=offset, limit=limit, total=total)

    def list_pcap_records(
        self, *, analysis_id: str, offset: int, limit: int
    ) -> dict[str, object]:
        analysis = self._pcap_analysis(analysis_id)
        offset, limit = _pcap_page(offset, limit)
        total = len(analysis.result.normalized_records)
        items = [
            _pcap_record_json(item)
            for item in analysis.result.normalized_records[offset : offset + limit]
        ]
        return _pcap_page_json(items, offset=offset, limit=limit, total=total)

    async def _generate_async(
        self,
        *,
        collector_id: str,
        unit_count: int,
        records_per_unit: int,
        seed: int,
        initial_sequence: int,
        include_options: bool,
        include_redefinition: bool,
        include_reboot: bool,
        rate_per_second: float,
    ) -> dict[str, Any]:
        try:
            record = self._collectors[collector_id]
        except KeyError as cause:
            raise WorkbenchServiceError(
                "FLOW_COLLECTOR_NOT_FOUND", "실행 중인 Flow collector를 선택하세요.", status=404
            ) from cause
        if record.protocol == "ipfix" and include_redefinition:
            raise WorkbenchServiceError(
                "FLOW_IPFIX_UDP_REDEFINITION_UNAVAILABLE",
                "IPFIX/UDP에서는 모호한 template 재정의를 생성하지 않습니다.",
            )
        protocol = {
            "netflow-v5": FlowWireProtocol.NETFLOW_V5,
            "netflow-v9": FlowWireProtocol.NETFLOW_V9,
            "ipfix": FlowWireProtocol.IPFIX,
        }[record.protocol]
        if protocol is FlowWireProtocol.NETFLOW_V5:
            include_options = False
            include_redefinition = False
        plan = FlowFixturePlan(
            protocol=protocol,
            seed=seed,
            data_record_counts=(records_per_unit,) * unit_count,
            initial_sequence=initial_sequence,
            include_options=include_options,
            include_redefinition=include_redefinition,
            include_reboot=include_reboot,
        )
        generator = FlowGenerator()
        fixture = generator.generate(plan)
        before = _processed_count(record.collector)
        started_at_ns = time.time_ns()
        replay_host = "127.0.0.1" if record.host == "0.0.0.0" else record.host
        replay_address = ipaddress.ip_address(replay_host)
        replay_cidr = f"{replay_address}/{32 if replay_address.version == 4 else 128}"
        replay = await generator.replay(
            fixture,
            FlowDestination(replay_host, record.port),
            policy=FlowReplayPolicy(
                allowed_destination_cidrs=(replay_cidr,),
                max_wire_units=1_000,
                max_data_records=100_000,
                max_wire_bytes=64 * 1024 * 1024,
                max_rate_per_second=1_000,
                max_duration_seconds=30,
            ),
            schedule=FlowReplaySchedule(
                FlowReplayMode.FIXED_RATE,
                fixed_rate_per_second=rate_per_second,
            ),
        )
        deadline = asyncio.get_running_loop().time() + 3
        while (
            _processed_count(record.collector) - before < len(fixture.units)
            and asyncio.get_running_loop().time() < deadline
        ):
            await asyncio.sleep(0.02)
        processed = _processed_count(record.collector) - before
        if processed < len(fixture.units):
            raise FlowGeneratorError(
                "FLOW_COLLECTOR_DRAIN_TIMEOUT",
                "collector did not process all generated wire units",
            )
        ended_at_ns = time.time_ns()
        request = {
            "collector_id": collector_id,
            "protocol": record.protocol,
            "unit_count": unit_count,
            "records_per_unit": records_per_unit,
            "seed": seed,
            "initial_sequence": initial_sequence,
            "include_options": include_options,
            "include_redefinition": include_redefinition,
            "include_reboot": include_reboot,
            "rate_per_second": rate_per_second,
        }
        result = {
            "generation_ledger": _json_value(asdict(fixture.ledger)),
            "replay": _json_value(asdict(replay)),
            "collector_stats": _json_value(asdict(record.collector.stats)),
        }
        return {
            "project_id": record.project_id,
            "protocol": record.protocol,
            "endpoint": f"{record.host}:{record.port}",
            "operation": "generate-replay",
            "request": request,
            "result": result,
            "started_at_ns": started_at_ns,
            "ended_at_ns": ended_at_ns,
        }

    async def _drain(self, record: _Collector) -> None:
        while not record.stop_event.is_set():
            try:
                result = await record.collector.receive(timeout_seconds=0.25)
            except TimeoutError:
                continue
            received_at_ns = time.time_ns()
            payload = _observation_payload(
                record.protocol,
                result,
                received_at_ns=received_at_ns,
                collector_id=record.collector_id,
            )
            observation = BulkObservation(
                id=new_uuid7(),
                project_id=record.project_id,
                protocol="flow",
                schema_version=_OBSERVATION_SCHEMA,
                received_at_ns=received_at_ns,
                payload_json=canonical_json(payload),
            )
            self._store.append_observations((observation,))

    def list_receipts(self, project_id: str | None = None) -> tuple[dict[str, Any], ...]:
        return self._receipts.list(project_id)

    def receipt_evidence(self, receipt_id: str) -> dict[str, Any]:
        receipt = self._receipts.get(receipt_id)
        artifact_id = receipt.get("artifact_id")
        if not isinstance(artifact_id, str) or not artifact_id:
            raise WorkbenchServiceError(
                "FLOW_EVIDENCE_UNAVAILABLE", "보호된 Flow 증적이 없습니다.", status=404
            )
        now = time.time_ns()
        plaintext = self._protection.decrypt_for_access(
            artifact_id,
            SecretAccessGrant(
                grant_id=new_uuid7(),
                artifact_id=artifact_id,
                actor="interactive-workbench",
                purpose=SecretAccessPurpose.VIEW,
                issued_at_ns=now,
                expires_at_ns=now + 60_000_000_000,
            ),
            purpose=SecretAccessPurpose.VIEW,
        )
        try:
            payload = json.loads(plaintext)
        except (UnicodeError, json.JSONDecodeError) as cause:
            raise WorkbenchServiceError(
                "FLOW_EVIDENCE_INVALID", "보호된 Flow 증적을 읽을 수 없습니다."
            ) from cause
        if not isinstance(payload, dict):
            raise WorkbenchServiceError(
                "FLOW_EVIDENCE_INVALID", "보호된 Flow 증적 형식이 올바르지 않습니다."
            )
        return payload

    def close(self) -> None:
        if self._closed:
            return
        try:
            self._async.submit(self._close_collectors_async())
        finally:
            self._pcap_analyses.clear()
            self._async.close()
            self._closed = True

    async def _close_collectors_async(self) -> None:
        for collector_id in tuple(self._collectors):
            await self._stop_collector_async(collector_id)

    def _project(self, project_id: str) -> None:
        if self._inventory.get_project(_text(project_id, "project_id")) is None:
            raise WorkbenchServiceError(
                "PROJECT_NOT_FOUND", "선택한 프로젝트를 찾을 수 없습니다.", status=404
            )

    def _pcap_analysis(self, analysis_id: str) -> _PcapAnalysis:
        try:
            return self._pcap_analyses[_text(analysis_id, "analysis_id")]
        except KeyError as cause:
            raise WorkbenchServiceError(
                "PCAPNG_ANALYSIS_NOT_FOUND",
                "현재 Workbench 세션에서 PCAPNG 분석 결과를 찾을 수 없습니다. 파일을 다시 분석하세요.",
                status=404,
            ) from cause

    def _require_open(self) -> None:
        if self._closed:
            raise WorkbenchServiceError(
                "FLOW_RUNTIME_CLOSED", "Flow 런타임이 종료되었습니다.", status=503
            )

    def _commit_receipt(
        self,
        *,
        project_id: str,
        protocol: str,
        endpoint: str,
        operation: str,
        request: dict[str, object],
        result: dict[str, object],
        started_at_ns: int,
        ended_at_ns: int,
    ) -> dict[str, object]:
        receipt_id = new_uuid7()
        metadata: dict[str, object] = {
            "schema_version": _RECEIPT_SCHEMA,
            "receipt_id": receipt_id,
            "project_id": project_id,
            "device_id": None,
            "device_name": "local-flow-collector",
            "endpoint_id": None,
            "endpoint": endpoint,
            "protocol": protocol,
            "operation": operation,
            "status": "PASSED",
            "started_at_ns": started_at_ns,
            "ended_at_ns": ended_at_ns,
            "duration_ms": round((ended_at_ns - started_at_ns) / 1_000_000, 3),
            "result_sha256": hashlib.sha256(_canonical_json(result)).hexdigest(),
            "error_code": None,
            "error_message": None,
        }
        artifact_id = new_uuid7()
        try:
            self._protection.protect(
                _canonical_json({"receipt": metadata, "request": request, "result": result}),
                project_id=project_id,
                artifact_id=artifact_id,
                schema_version=_EVIDENCE_SCHEMA,
                provenance_hash=hashlib.sha256(_canonical_json(metadata)).hexdigest(),
            )
        except Exception:
            artifact_id = ""
            metadata["status"] = "INCONCLUSIVE"
            metadata["error_code"] = "FLOW_EVIDENCE_COMMIT_FAILED"
            metadata["error_message"] = "Flow 전송은 끝났지만 보호 증적 저장에 실패했습니다."
        metadata["artifact_id"] = artifact_id or None
        self._receipts.save(metadata)
        return {**metadata, "result": result}


def _observation_payload(
    protocol: str,
    result: FlowResult,
    *,
    received_at_ns: int,
    collector_id: str,
) -> dict[str, object]:
    if isinstance(result, NetFlowV5CollectorEvent):
        raw = result.packet.raw
        records = [_json_value(asdict(item)) for item in result.packet.records]
        return {
            "collector_id": collector_id,
            "wire_protocol": protocol,
            "received_at_ns": received_at_ns,
            "exporter_address": result.source_address,
            "exporter_port": result.source_port,
            "exporter_scope": _json_value(asdict(result.sequence.exporter)),
            "sequence": _json_value(asdict(result.sequence)),
            "header": _json_value(asdict(result.packet.header)),
            "records": records,
            "record_count": len(records),
            "template_events": [],
            "quarantine_events": [],
            "raw_sha256": result.packet.raw_sha256,
            "raw_hex": raw.hex(),
        }
    if isinstance(result, NetFlowV9ProcessResult):
        raw = result.packet.raw
        data_sets = result.data_sets
        exporter = result.exporter
        header = result.packet.header
        raw_sha256 = result.packet.raw_sha256
    else:
        raw = result.message.raw
        data_sets = result.data_sets
        exporter = result.exporter
        header = result.message.header
        raw_sha256 = result.message.raw_sha256
    records: list[dict[str, object]] = []
    for data_set in data_sets:
        for item in data_set.records:
            records.append(
                {
                    "template_id": data_set.template_key.template_id,
                    "template_generation": data_set.template_generation,
                    "template_kind": data_set.template_kind.value,
                    "order_violation": data_set.order_violation,
                    "index": item.index,
                    "start_time_ns": item.start_time_ns,
                    "end_time_ns": item.end_time_ns,
                    "fields": [
                        {
                            "name": field.name,
                            "value": _json_value(field.value),
                            "specifier": _json_value(asdict(field.specifier)),
                            "raw": _json_value(field.raw),
                        }
                        for field in item.fields
                    ],
                }
            )
    return {
        "collector_id": collector_id,
        "wire_protocol": protocol,
        "received_at_ns": received_at_ns,
        "exporter_address": exporter.exporter_source_address,
        "exporter_port": exporter.exporter_source_port_or_session,
        "exporter_scope": _json_value(asdict(exporter)),
        "sequence": _json_value(asdict(result.sequence)),
        "header": _json_value(asdict(header)),
        "records": records,
        "record_count": len(records),
        "template_events": _json_value([asdict(item) for item in result.template_events]),
        "quarantine_events": _json_value([asdict(item) for item in result.quarantine_events]),
        "raw_sha256": raw_sha256,
        "raw_hex": raw.hex(),
    }


def _collector_json(record: _Collector) -> dict[str, object]:
    last_error = record.collector.last_error
    return {
        "collector_id": record.collector_id,
        "project_id": record.project_id,
        "protocol": record.protocol,
        "host": record.host,
        "port": record.port,
        "started_at_ns": record.started_at_ns,
        "state": "RUNNING",
        "stats": _json_value(asdict(record.collector.stats)),
        "last_error": None
        if last_error is None
        else {"code": last_error.code, "message": str(last_error)},
    }


def _pcap_analysis_json(analysis: _PcapAnalysis) -> dict[str, object]:
    dispositions: dict[str, int] = {}
    for item in analysis.result.packet_results:
        key = item.disposition.value
        dispositions[key] = dispositions.get(key, 0) + 1
    protocols: dict[str, int] = {}
    for item in analysis.result.normalized_records:
        protocols[item.wire_protocol] = protocols.get(item.wire_protocol, 0) + 1
    return {
        "analysis_id": analysis.analysis_id,
        "project_id": analysis.project_id,
        "file_path": analysis.file_path,
        "file_name": analysis.file_name,
        "started_at_ns": analysis.started_at_ns,
        "ended_at_ns": analysis.ended_at_ns,
        "duration_ms": round(
            (analysis.ended_at_ns - analysis.started_at_ns) / 1_000_000, 3
        ),
        "pcapng_sha256": analysis.result.pcapng_sha256,
        "result_key": analysis.result.result_key,
        "interface_count": len(analysis.result.interfaces),
        "packet_count": len(analysis.result.packets),
        "packet_result_count": len(analysis.result.packet_results),
        "normalized_record_count": len(analysis.result.normalized_records),
        "transmitted_packet_count": analysis.result.transmitted_packet_count,
        "dispositions": dispositions,
        "protocol_record_counts": protocols,
        "interfaces": [
            {
                "section_index": item.section_index,
                "interface_id": item.interface_id,
                "link_type": item.link_type,
                "snap_length": item.snap_length,
                "name": item.name,
                "timestamp_resolution_denominator": item.timestamp_resolution_denominator,
                "timestamp_offset_seconds": item.timestamp_offset_seconds,
                "raw_block_sha256": item.raw_block_sha256,
            }
            for item in analysis.result.interfaces
        ],
    }


def _pcap_record_json(record: object) -> dict[str, object]:
    return _json_value(asdict(record))


def _pcap_page(offset: int, limit: int) -> tuple[int, int]:
    if isinstance(offset, bool) or offset < 0:
        raise WorkbenchServiceError(
            "PCAPNG_PAGE_OFFSET_INVALID", "PCAPNG 페이지 offset은 0 이상이어야 합니다."
        )
    if isinstance(limit, bool) or not 1 <= limit <= _MAX_PCAP_PAGE_SIZE:
        raise WorkbenchServiceError(
            "PCAPNG_PAGE_LIMIT_INVALID",
            f"PCAPNG 페이지 크기는 1~{_MAX_PCAP_PAGE_SIZE}여야 합니다.",
        )
    return offset, limit


def _pcap_page_json(
    items: list[dict[str, object]], *, offset: int, limit: int, total: int
) -> dict[str, object]:
    next_offset = offset + len(items)
    return {
        "items": items,
        "offset": offset,
        "limit": limit,
        "total": total,
        "has_previous": offset > 0,
        "has_next": next_offset < total,
        "previous_offset": max(0, offset - limit) if offset > 0 else None,
        "next_offset": next_offset if next_offset < total else None,
    }


def _processed_count(collector: FlowCollector) -> int:
    stats = collector.stats
    if isinstance(collector, NetFlowV5Collector):
        return stats.packets_decoded
    if isinstance(collector, NetFlowV9Collector):
        return stats.packets_processed
    return stats.messages_processed


def _protocol(value: str) -> str:
    selected = _text(value, "protocol").casefold().replace("_", "-")
    aliases = {
        "netflow-v5": "netflow-v5",
        "v5": "netflow-v5",
        "netflow-v9": "netflow-v9",
        "v9": "netflow-v9",
        "ipfix": "ipfix",
    }
    try:
        return aliases[selected]
    except KeyError as cause:
        raise WorkbenchServiceError(
            "FLOW_PROTOCOL_INVALID", "Flow 프로토콜은 NetFlow v5, v9 또는 IPFIX여야 합니다."
        ) from cause


def _collector_bind_host(value: str) -> str:
    try:
        address = ipaddress.ip_address(_text(value, "bind_host"))
    except ValueError as cause:
        raise WorkbenchServiceError(
            "FLOW_BIND_HOST_INVALID", "Flow 수신 주소는 IPv4 주소여야 합니다."
        ) from cause
    if address.version != 4 or address.is_multicast:
        raise WorkbenchServiceError(
            "FLOW_BIND_HOST_INVALID",
            "Flow 수신 주소는 0.0.0.0 또는 로컬 NIC의 IPv4 주소여야 합니다.",
        )
    return str(address)


def _text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise WorkbenchServiceError("FLOW_INPUT_INVALID", f"{label} 값이 올바르지 않습니다.")
    return value


def _json_value(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, bytes):
        return {
            "hex": value.hex(),
            "length": len(value),
            "sha256": hashlib.sha256(value).hexdigest(),
        }
    if isinstance(value, dict):
        return {str(key): _json_value(item) for key, item in value.items()}
    if isinstance(value, tuple | list):
        return [_json_value(item) for item in value]
    return value


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        _json_value(value),
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
