"""Product-facing loopback Syslog collectors, event viewer, and generator."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import os
import ssl
import threading
import time
from collections.abc import Coroutine
from concurrent.futures import Future
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from netverify.engine import ProjectDeviceService
from netverify.security import (
    EvidenceProtectionService,
    SecretAccessGrant,
    SecretAccessPurpose,
)
from netverify.storage import BulkObservationStore, new_uuid7
from netverify.syslog import (
    SemanticReplaySource,
    SyslogDestination,
    SyslogFraming,
    SyslogGenerator,
    SyslogGeneratorError,
    SyslogGeneratorPlan,
    SyslogGeneratorPolicy,
    SyslogGeneratorTransport,
    SyslogIngestService,
    SyslogParser,
    SyslogParserProfile,
    SyslogReplayMode,
    SyslogTcpCollector,
    SyslogTcpProfile,
    SyslogTlsCollector,
    SyslogTlsProfile,
    SyslogUdpCollector,
)

from .netconf_service import WorkbenchServiceError

_RECEIPT_SCHEMA = "netverify-syslog-operation-receipt/v1"
_EVIDENCE_SCHEMA = "netverify-syslog-operation-evidence/v1"
_MAX_RECEIPTS = 500
_MAX_EVENTS = 200
_MAX_COUNT = 1000
_MAX_RATE = 1000.0
_MAX_DURATION_SECONDS = 30.0
_POLICY_TTL_NS = 60 * 1_000_000_000
_DEFAULT_CIPHER = "ECDHE-RSA-AES256-GCM-SHA384"


@dataclass(slots=True)
class _Listener:
    listener_id: str
    project_id: str
    transport: str
    framing: str
    host: str
    port: int
    started_at_ns: int
    allowed_source_cidrs: tuple[str, ...]
    external_bind: bool
    collector: SyslogUdpCollector | SyslogTcpCollector | SyslogTlsCollector
    tls_profile: dict[str, object] | None


class _AsyncRuntime:
    """Keep collector sockets on one long-lived asyncio event loop."""

    def __init__(self) -> None:
        self._ready = threading.Event()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread = threading.Thread(
            target=self._run,
            name="netverify-syslog-runtime",
            daemon=True,
        )
        self._thread.start()
        if not self._ready.wait(timeout=5):
            raise RuntimeError("Syslog async runtime did not start")

    def submit(self, operation: Coroutine[Any, Any, Any], *, timeout: float = 45.0) -> Any:
        loop = self._loop
        if loop is None or not loop.is_running():
            operation.close()
            raise RuntimeError("Syslog async runtime is not running")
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


class _SyslogReceiptStore:
    def __init__(self, root: Path) -> None:
        self._root = root.resolve()
        self._root.mkdir(parents=True, exist_ok=True)

    def save(self, receipt: dict[str, object]) -> None:
        receipt_id = _required_text(receipt.get("receipt_id"), "receipt_id")
        path = self._path(receipt_id)
        temporary = path.with_name(f"{path.name}.{os.getpid()}.partial")
        temporary.write_bytes(_canonical_json(receipt))
        os.replace(temporary, path)

    def get(self, receipt_id: str) -> dict[str, Any]:
        try:
            payload = json.loads(self._path(receipt_id).read_text(encoding="utf-8"))
        except FileNotFoundError as cause:
            raise WorkbenchServiceError(
                "SYSLOG_RECEIPT_NOT_FOUND",
                "요청한 Syslog 실행 기록을 찾을 수 없습니다.",
                status=404,
            ) from cause
        except (OSError, UnicodeError, json.JSONDecodeError) as cause:
            raise WorkbenchServiceError(
                "SYSLOG_RECEIPT_INVALID",
                "Syslog 실행 기록을 읽을 수 없습니다.",
                status=500,
            ) from cause
        if not isinstance(payload, dict) or payload.get("schema_version") != _RECEIPT_SCHEMA:
            raise WorkbenchServiceError(
                "SYSLOG_RECEIPT_INVALID",
                "Syslog 실행 기록 형식이 올바르지 않습니다.",
                status=500,
            )
        return payload

    def list(self, project_id: str | None = None) -> tuple[dict[str, Any], ...]:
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
        return tuple(records[:_MAX_RECEIPTS])

    def _path(self, receipt_id: str) -> Path:
        if not receipt_id or any(ch not in "0123456789abcdef-" for ch in receipt_id):
            raise WorkbenchServiceError(
                "SYSLOG_RECEIPT_ID_INVALID", "Syslog 실행 기록 ID가 올바르지 않습니다."
            )
        path = (self._root / f"{receipt_id}.json").resolve()
        if path.parent != self._root:
            raise WorkbenchServiceError(
                "SYSLOG_RECEIPT_ID_INVALID", "Syslog 실행 기록 경로가 올바르지 않습니다."
            )
        return path


class SyslogWorkbenchService:
    """Own transient collectors while persisting normalized events and receipts."""

    def __init__(
        self,
        inventory: ProjectDeviceService,
        store: BulkObservationStore,
        protection: EvidenceProtectionService,
        receipts_root: Path,
    ) -> None:
        if not isinstance(store, BulkObservationStore):
            raise TypeError("store must implement BulkObservationStore")
        if not isinstance(protection, EvidenceProtectionService):
            raise TypeError("protection must be EvidenceProtectionService")
        self._inventory = inventory
        self._store = store
        self._protection = protection
        self._receipts = _SyslogReceiptStore(receipts_root)
        self._async = _AsyncRuntime()
        self._listeners: dict[str, _Listener] = {}
        self._closed = False

    def start_listener(
        self,
        *,
        project_id: str,
        transport: str,
        port: int,
        framing: str,
        bind_host: str = "127.0.0.1",
        allowed_source_cidrs: tuple[str, ...] = ("127.0.0.1/32",),
        external_bind_opt_in: bool = False,
        wildcard_opt_in: bool = False,
        certificate_path: str = "",
        private_key_path: str = "",
        trust_store_path: str = "",
        expected_peer_identity: str = "",
        cipher: str = _DEFAULT_CIPHER,
    ) -> dict[str, object]:
        self._require_open()
        project_id = _required_text(project_id, "project_id")
        if self._inventory.get_project(project_id) is None:
            raise WorkbenchServiceError(
                "PROJECT_NOT_FOUND", "프로젝트를 찾을 수 없습니다.", status=404
            )
        normalized_host, normalized_cidrs, external_bind = _listener_scope(
            bind_host=bind_host,
            allowed_source_cidrs=allowed_source_cidrs,
            external_bind_opt_in=external_bind_opt_in,
            wildcard_opt_in=wildcard_opt_in,
        )
        try:
            return self._async.submit(
                self._start_listener_async(
                    project_id=project_id,
                    transport=transport,
                    port=port,
                    framing=framing,
                    bind_host=normalized_host,
                    allowed_source_cidrs=normalized_cidrs,
                    external_bind=external_bind,
                    certificate_path=certificate_path,
                    private_key_path=private_key_path,
                    trust_store_path=trust_store_path,
                    expected_peer_identity=expected_peer_identity,
                    cipher=cipher,
                )
            )
        except WorkbenchServiceError:
            raise
        except Exception as cause:
            code, message = _safe_error(cause)
            raise WorkbenchServiceError(code, message, status=502) from cause

    def stop_listener(self, listener_id: str) -> dict[str, object]:
        self._require_open()
        try:
            return self._async.submit(self._stop_listener_async(listener_id))
        except WorkbenchServiceError:
            raise
        except Exception as cause:
            code, message = _safe_error(cause)
            raise WorkbenchServiceError(code, message, status=502) from cause

    def list_listeners(self, project_id: str) -> tuple[dict[str, object], ...]:
        self._require_open()
        return self._async.submit(
            self._list_listeners_async(_required_text(project_id, "project_id"))
        )

    def list_events(
        self,
        *,
        project_id: str,
        after_id: str | None = None,
        limit: int = 100,
    ) -> tuple[dict[str, object], ...]:
        self._require_open()
        if limit < 1 or limit > _MAX_EVENTS:
            raise WorkbenchServiceError(
                "SYSLOG_EVENT_LIMIT_INVALID", f"Syslog 이벤트 조회 제한은 1~{_MAX_EVENTS}입니다."
            )
        return self._async.submit(
            self._list_events_async(
                _required_text(project_id, "project_id"),
                after_id=after_id,
                limit=limit,
            )
        )

    def generate(
        self,
        *,
        listener_id: str,
        replay_mode: str,
        source_event_id: str,
        count: int,
        rate_per_second: float,
        seed: int,
        malformed_fixture: str,
        malformed_every: int | None,
        lab_opt_in: bool,
        client_certificate_path: str = "",
        client_private_key_path: str = "",
        client_trust_store_path: str = "",
        tls_server_hostname: str = "",
        cipher: str = _DEFAULT_CIPHER,
    ) -> dict[str, object]:
        self._require_open()
        if lab_opt_in is not True:
            raise WorkbenchServiceError(
                "SYSLOG_GENERATOR_LAB_OPT_IN_REQUIRED",
                "Syslog 테스트 트래픽 생성에는 Lab 대상 동의가 필요합니다.",
            )
        if count < 1 or count > _MAX_COUNT:
            raise WorkbenchServiceError(
                "SYSLOG_GENERATOR_COUNT_INVALID", f"메시지 수는 1~{_MAX_COUNT}여야 합니다."
            )
        if rate_per_second <= 0 or rate_per_second > _MAX_RATE:
            raise WorkbenchServiceError(
                "SYSLOG_GENERATOR_RATE_INVALID", f"전송률은 0 초과 {_MAX_RATE:g} 이하이어야 합니다."
            )
        if count > 1 and (count - 1) / rate_per_second > _MAX_DURATION_SECONDS:
            raise WorkbenchServiceError(
                "SYSLOG_GENERATOR_DURATION_EXCEEDED",
                f"계획된 전송 시간은 {_MAX_DURATION_SECONDS:g}초를 초과할 수 없습니다.",
            )
        try:
            return self._async.submit(
                self._generate_async(
                    listener_id=listener_id,
                    replay_mode=replay_mode,
                    source_event_id=source_event_id,
                    count=count,
                    rate_per_second=rate_per_second,
                    seed=seed,
                    malformed_fixture=malformed_fixture,
                    malformed_every=malformed_every,
                    client_certificate_path=client_certificate_path,
                    client_private_key_path=client_private_key_path,
                    client_trust_store_path=client_trust_store_path,
                    tls_server_hostname=tls_server_hostname,
                    cipher=cipher,
                ),
                timeout=_MAX_DURATION_SECONDS + 15,
            )
        except WorkbenchServiceError:
            raise
        except Exception as cause:
            code, message = _safe_error(cause)
            raise WorkbenchServiceError(code, message, status=502) from cause

    def list_receipts(self, project_id: str | None = None) -> tuple[dict[str, Any], ...]:
        return self._receipts.list(project_id)

    def receipt_evidence(self, receipt_id: str) -> dict[str, Any]:
        receipt = self._receipts.get(receipt_id)
        artifact_id = receipt.get("artifact_id")
        if not isinstance(artifact_id, str) or not artifact_id:
            raise WorkbenchServiceError(
                "SYSLOG_EVIDENCE_UNAVAILABLE", "보호된 Syslog 증적이 없습니다.", status=404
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
                "SYSLOG_EVIDENCE_INVALID", "보호된 Syslog 증적 형식이 올바르지 않습니다."
            ) from cause
        if not isinstance(payload, dict):
            raise WorkbenchServiceError(
                "SYSLOG_EVIDENCE_INVALID", "보호된 Syslog 증적 형식이 올바르지 않습니다."
            )
        return payload

    def close(self) -> None:
        if self._closed:
            return
        try:
            self._async.submit(self._close_listeners_async())
        finally:
            self._async.close()
            self._closed = True

    async def _start_listener_async(
        self,
        *,
        project_id: str,
        transport: str,
        port: int,
        framing: str,
        bind_host: str,
        allowed_source_cidrs: tuple[str, ...],
        external_bind: bool,
        certificate_path: str,
        private_key_path: str,
        trust_store_path: str,
        expected_peer_identity: str,
        cipher: str,
    ) -> dict[str, object]:
        selected_transport = _transport(transport)
        if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535:
            raise WorkbenchServiceError(
                "SYSLOG_LISTENER_PORT_INVALID", "수신 포트는 0~65535여야 합니다."
            )
        selected_framing = _framing(framing)
        parser = self._parser(project_id)
        ingest = SyslogIngestService(
            project_id,
            parser,
            self._store,
            allowed_source_cidrs=allowed_source_cidrs,
        )
        tls_payload: dict[str, object] | None = None
        if selected_transport == "udp":
            collector = await SyslogUdpCollector.start(
                ingest,
                host=bind_host,
                port=port,
                allow_non_loopback=external_bind,
            )
            selected_framing = SyslogFraming.OCTET_COUNTING
            framing_text = "datagram"
        else:
            tcp_profile = SyslogTcpProfile(selected_framing)
            framing_text = selected_framing.value
            if selected_transport == "tcp":
                collector = await SyslogTcpCollector.start(
                    ingest,
                    tcp_profile,
                    host=bind_host,
                    port=port,
                    allow_non_loopback=external_bind,
                )
            else:
                tls_profile = SyslogTlsProfile(
                    certificate_path=_required_path(certificate_path, "server certificate"),
                    private_key_path=_required_path(private_key_path, "server private key"),
                    trust_store_path=_required_path(trust_store_path, "client trust store"),
                    expected_peer_identity=_required_text(
                        expected_peer_identity, "expected_peer_identity"
                    ),
                    cipher_allowlist=(_required_text(cipher, "cipher"),),
                )
                collector = await SyslogTlsCollector.start(
                    ingest,
                    tcp_profile,
                    tls_profile,
                    host=bind_host,
                    port=port,
                    allow_non_loopback=external_bind,
                )
                tls_payload = tls_profile.to_payload()
        listener_id = new_uuid7()
        host, actual_port = collector.local_address
        listener = _Listener(
            listener_id=listener_id,
            project_id=project_id,
            transport=selected_transport,
            framing=framing_text,
            host=host,
            port=actual_port,
            started_at_ns=time.time_ns(),
            allowed_source_cidrs=allowed_source_cidrs,
            external_bind=external_bind,
            collector=collector,
            tls_profile=tls_payload,
        )
        self._listeners[listener_id] = listener
        return _listener_json(listener)

    async def _stop_listener_async(self, listener_id: str) -> dict[str, object]:
        listener_id = _required_text(listener_id, "listener_id")
        listener = self._listeners.pop(listener_id, None)
        if listener is None:
            raise WorkbenchServiceError(
                "SYSLOG_LISTENER_NOT_FOUND", "Syslog 수신기를 찾을 수 없습니다.", status=404
            )
        before = _listener_json(listener)
        await listener.collector.close()
        return {**before, "state": "STOPPED", "stopped_at_ns": time.time_ns()}

    async def _list_listeners_async(self, project_id: str) -> tuple[dict[str, object], ...]:
        return tuple(
            _listener_json(listener)
            for listener in self._listeners.values()
            if listener.project_id == project_id
        )

    async def _list_events_async(
        self, project_id: str, *, after_id: str | None, limit: int
    ) -> tuple[dict[str, object], ...]:
        records = self._store.list_observations(
            project_id, protocol="syslog", after_id=after_id, limit=limit
        )
        events: list[dict[str, object]] = []
        for observation in reversed(records):
            try:
                payload = json.loads(observation.payload_json)
            except json.JSONDecodeError:
                continue
            if not isinstance(payload, dict):
                continue
            events.append(
                {
                    **payload,
                    "observation_id": observation.id,
                    "schema_version": observation.schema_version,
                }
            )
        return tuple(events)

    async def _generate_async(
        self,
        *,
        listener_id: str,
        replay_mode: str,
        source_event_id: str,
        count: int,
        rate_per_second: float,
        seed: int,
        malformed_fixture: str,
        malformed_every: int | None,
        client_certificate_path: str,
        client_private_key_path: str,
        client_trust_store_path: str,
        tls_server_hostname: str,
        cipher: str,
    ) -> dict[str, object]:
        listener = self._listeners.get(_required_text(listener_id, "listener_id"))
        if listener is None:
            raise WorkbenchServiceError(
                "SYSLOG_LISTENER_NOT_FOUND", "실행 중인 Syslog 수신기를 선택하세요.", status=404
            )
        try:
            generator_target_is_loopback = ipaddress.ip_address(listener.host).is_loopback
        except ValueError:
            generator_target_is_loopback = False
        if not generator_target_is_loopback:
            raise WorkbenchServiceError(
                "SYSLOG_GENERATOR_LOOPBACK_REQUIRED",
                "내장 Syslog 테스트 생성기는 루프백 수신기에만 전송할 수 있습니다.",
            )
        mode = _replay_mode(replay_mode)
        transport = SyslogGeneratorTransport(listener.transport)
        destination = SyslogDestination(transport, listener.host, listener.port)
        now = time.time_ns()
        framing = (
            SyslogFraming.OCTET_COUNTING
            if listener.transport == "udp" or listener.framing == "auto-bounded"
            else SyslogFraming(listener.framing)
        )
        fixture = malformed_fixture.strip() or None
        if fixture is not None and fixture not in {
            "invalid-utf8",
            "missing-pri",
            "control-character",
        }:
            raise WorkbenchServiceError(
                "SYSLOG_MALFORMED_FIXTURE_INVALID", "지원하지 않는 malformed fixture입니다."
            )
        if (fixture is None) != (malformed_every is None):
            raise WorkbenchServiceError(
                "SYSLOG_MALFORMED_INTERVAL_INVALID",
                "malformed fixture와 적용 간격은 함께 지정해야 합니다.",
            )
        plan = SyslogGeneratorPlan(
            seed=seed,
            destination=destination,
            source_host="127.0.0.1",
            source_port=0,
            count=count,
            rate_per_second=rate_per_second,
            replay_mode=mode,
            forwarding_loop_marker=f"workbench-{listener.listener_id}",
            timestamp=datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            framing=framing,
            malformed_fixture=fixture,
            malformed_every=malformed_every,
        )
        policy = SyslogGeneratorPolicy(
            policy_id=new_uuid7(),
            allowed_destinations=(destination,),
            allowed_source_hosts=("127.0.0.1",),
            max_count=count,
            max_rate_per_second=rate_per_second,
            issued_at_ns=now,
            expires_at_ns=now + _POLICY_TTL_NS,
        )
        semantic_source = (
            self._semantic_source(listener.project_id, source_event_id)
            if mode is SyslogReplayMode.SEMANTIC_REGENERATE
            else None
        )
        tls_context: ssl.SSLContext | None = None
        server_hostname: str | None = None
        if transport is SyslogGeneratorTransport.TLS:
            tls_context = _tls_client_context(
                certificate_path=client_certificate_path,
                private_key_path=client_private_key_path,
                trust_store_path=client_trust_store_path,
                cipher=cipher,
            )
            server_hostname = _required_text(tls_server_hostname, "tls_server_hostname")
        started = time.time_ns()
        try:
            result = await SyslogGenerator().execute(
                plan,
                policy,
                semantic_source=semantic_source,
                tls_context=tls_context,
                tls_server_hostname=server_hostname,
            )
            result_json = {
                **asdict(result),
                "ledger": [asdict(item) for item in result.ledger],
            }
            return self._finalize(
                listener,
                operation="SEMANTIC_REPLAY" if semantic_source is not None else "GENERATE",
                status="PASSED",
                started_at_ns=started,
                ended_at_ns=time.time_ns(),
                error_code=None,
                error_message=None,
                request={
                    "plan_sha256": plan.plan_sha256,
                    "count": count,
                    "rate_per_second": rate_per_second,
                    "replay_mode": mode.value,
                    "source_event_id": source_event_id or None,
                    "malformed_fixture": fixture,
                    "malformed_every": malformed_every,
                },
                result=result_json,
            )
        except Exception as cause:
            code, message = _safe_error(cause)
            self._finalize(
                listener,
                operation="SEMANTIC_REPLAY" if semantic_source is not None else "GENERATE",
                status="FAILED",
                started_at_ns=started,
                ended_at_ns=time.time_ns(),
                error_code=code,
                error_message=message,
                request={
                    "plan_sha256": plan.plan_sha256,
                    "count": count,
                    "rate_per_second": rate_per_second,
                    "replay_mode": mode.value,
                    "source_event_id": source_event_id or None,
                },
                result={},
            )
            raise

    async def _close_listeners_async(self) -> None:
        listeners = tuple(self._listeners.values())
        self._listeners.clear()
        if listeners:
            await asyncio.gather(
                *(listener.collector.close() for listener in listeners),
                return_exceptions=True,
            )

    def _parser(self, project_id: str) -> SyslogParser:
        project = self._inventory.get_project(project_id)
        if project is None:
            raise WorkbenchServiceError(
                "PROJECT_NOT_FOUND", "프로젝트를 찾을 수 없습니다.", status=404
            )
        minutes = _timezone_offset_minutes(project.timezone)
        return SyslogParser(SyslogParserProfile(project.timezone, minutes))

    def _semantic_source(self, project_id: str, event_id: str) -> SemanticReplaySource:
        event_id = _required_text(event_id, "source_event_id")
        after_id: str | None = None
        for _ in range(500):
            records = self._store.list_observations(
                project_id, protocol="syslog", after_id=after_id, limit=_MAX_EVENTS
            )
            for observation in records:
                try:
                    payload = json.loads(observation.payload_json)
                except json.JSONDecodeError:
                    continue
                if isinstance(payload, dict) and payload.get("event_id") == event_id:
                    return SemanticReplaySource(
                        original_event_id=event_id,
                        pri=int(payload.get("pri") or 13),
                        hostname=str(payload.get("hostname") or "-"),
                        app_name=str(payload.get("app_name") or "-"),
                        procid=str(payload.get("procid") or "-"),
                        msgid=str(payload.get("msgid") or "-"),
                        message=str(payload.get("message") or ""),
                        source_was_redacted=True,
                    )
            if len(records) < _MAX_EVENTS:
                break
            after_id = records[-1].id
        raise WorkbenchServiceError(
            "SYSLOG_SOURCE_EVENT_NOT_FOUND", "의미 기반 재생 원본 이벤트를 찾을 수 없습니다."
        )

    def _finalize(
        self,
        listener: _Listener,
        *,
        operation: str,
        status: str,
        started_at_ns: int,
        ended_at_ns: int,
        error_code: str | None,
        error_message: str | None,
        request: dict[str, object],
        result: dict[str, object],
    ) -> dict[str, object]:
        receipt_id = new_uuid7()
        metadata: dict[str, object] = {
            "schema_version": _RECEIPT_SCHEMA,
            "receipt_id": receipt_id,
            "project_id": listener.project_id,
            "device_id": None,
            "device_name": "local-syslog-listener",
            "endpoint_id": listener.listener_id,
            "endpoint": f"{listener.host}:{listener.port}",
            "protocol": "syslog",
            "transport": listener.transport,
            "operation": operation,
            "status": status,
            "started_at_ns": started_at_ns,
            "ended_at_ns": ended_at_ns,
            "duration_ms": round((ended_at_ns - started_at_ns) / 1_000_000, 3),
            "result_sha256": hashlib.sha256(_canonical_json(result)).hexdigest(),
            "error_code": error_code,
            "error_message": error_message,
        }
        artifact_id = new_uuid7()
        try:
            self._protection.protect(
                _canonical_json({"receipt": metadata, "request": request, "result": result}),
                project_id=listener.project_id,
                artifact_id=artifact_id,
                schema_version=_EVIDENCE_SCHEMA,
                provenance_hash=hashlib.sha256(_canonical_json(metadata)).hexdigest(),
            )
        except Exception:
            artifact_id = ""
            if metadata["status"] == "PASSED":
                metadata["status"] = "INCONCLUSIVE"
            metadata["error_code"] = "SYSLOG_EVIDENCE_COMMIT_FAILED"
            metadata["error_message"] = "Syslog 실행은 끝났지만 보호 증적 저장에 실패했습니다."
        metadata["artifact_id"] = artifact_id or None
        self._receipts.save(metadata)
        return {**metadata, "result": result}

    def _require_open(self) -> None:
        if self._closed:
            raise WorkbenchServiceError(
                "SYSLOG_RUNTIME_CLOSED", "Syslog 로컬 런타임이 종료되었습니다.", status=503
            )


def _listener_json(listener: _Listener) -> dict[str, object]:
    return {
        "listener_id": listener.listener_id,
        "project_id": listener.project_id,
        "transport": listener.transport,
        "framing": listener.framing,
        "host": listener.host,
        "port": listener.port,
        "started_at_ns": listener.started_at_ns,
        "allowed_source_cidrs": list(listener.allowed_source_cidrs),
        "external_bind": listener.external_bind,
        "state": "RUNNING",
        "stats": asdict(listener.collector.stats),
        "tls_profile": listener.tls_profile,
    }


def _listener_scope(
    *,
    bind_host: str,
    allowed_source_cidrs: tuple[str, ...],
    external_bind_opt_in: bool,
    wildcard_opt_in: bool,
) -> tuple[str, tuple[str, ...], bool]:
    bind_text = _required_text(bind_host, "bind_host")
    try:
        bind_address = ipaddress.ip_address(bind_text)
    except ValueError as cause:
        raise WorkbenchServiceError(
            "SYSLOG_BIND_HOST_INVALID", "수신 주소는 정확한 IPv4 주소여야 합니다."
        ) from cause
    if not isinstance(bind_address, ipaddress.IPv4Address) or bind_address.is_multicast:
        raise WorkbenchServiceError(
            "SYSLOG_BIND_HOST_INVALID", "수신 주소는 유니캐스트 IPv4 주소여야 합니다."
        )
    external_bind = not bind_address.is_loopback
    if external_bind and external_bind_opt_in is not True:
        raise WorkbenchServiceError(
            "SYSLOG_EXTERNAL_BIND_OPT_IN_REQUIRED",
            "외부 장비 Syslog 수신 승인이 필요합니다.",
        )
    if bind_address.is_unspecified and wildcard_opt_in is not True:
        raise WorkbenchServiceError(
            "SYSLOG_WILDCARD_OPT_IN_REQUIRED",
            "모든 로컬 인터페이스에서 수신하려면 별도 승인이 필요합니다.",
        )
    if (
        not isinstance(allowed_source_cidrs, tuple)
        or not allowed_source_cidrs
        or len(allowed_source_cidrs) > 32
    ):
        raise WorkbenchServiceError(
            "SYSLOG_SOURCE_ALLOWLIST_INVALID",
            "허용 출발지 CIDR은 1~32개여야 합니다.",
        )
    networks: list[ipaddress.IPv4Network] = []
    for cidr in allowed_source_cidrs:
        if not isinstance(cidr, str) or not cidr or cidr != cidr.strip():
            raise WorkbenchServiceError(
                "SYSLOG_SOURCE_ALLOWLIST_INVALID",
                "허용 출발지 CIDR 형식이 올바르지 않습니다.",
            )
        try:
            network = ipaddress.ip_network(cidr, strict=False)
        except ValueError as cause:
            raise WorkbenchServiceError(
                "SYSLOG_SOURCE_ALLOWLIST_INVALID",
                "허용 출발지 CIDR 형식이 올바르지 않습니다.",
            ) from cause
        if not isinstance(network, ipaddress.IPv4Network) or network.is_multicast:
            raise WorkbenchServiceError(
                "SYSLOG_SOURCE_ALLOWLIST_INVALID",
                "허용 출발지는 유니캐스트 IPv4 CIDR이어야 합니다.",
            )
        if network.prefixlen == 0 and wildcard_opt_in is not True:
            raise WorkbenchServiceError(
                "SYSLOG_WILDCARD_OPT_IN_REQUIRED",
                "모든 출발지를 허용하려면 별도 승인이 필요합니다.",
            )
        networks.append(network)
    if not external_bind and any(not network.is_loopback for network in networks):
        raise WorkbenchServiceError(
            "SYSLOG_SOURCE_ALLOWLIST_INVALID",
            "루프백 수신기는 루프백 출발지만 허용할 수 있습니다.",
        )
    return str(bind_address), tuple(str(network) for network in networks), external_bind


def _transport(value: str) -> str:
    selected = _required_text(value, "transport").casefold()
    if selected not in {"udp", "tcp", "tls"}:
        raise WorkbenchServiceError(
            "SYSLOG_TRANSPORT_INVALID", "Syslog transport는 UDP, TCP 또는 TLS여야 합니다."
        )
    return selected


def _framing(value: str) -> SyslogFraming:
    try:
        return SyslogFraming(_required_text(value, "framing"))
    except ValueError as cause:
        raise WorkbenchServiceError(
            "SYSLOG_FRAMING_INVALID", "Syslog stream framing 설정이 올바르지 않습니다."
        ) from cause


def _replay_mode(value: str) -> SyslogReplayMode:
    selected = _required_text(value, "replay_mode")
    if selected == SyslogReplayMode.EXACT_WIRE.value:
        raise WorkbenchServiceError(
            "SYSLOG_EXACT_REPLAY_UI_UNAVAILABLE",
            "Exact-wire 재생은 암호화 원문 승인 흐름에서만 사용할 수 있습니다.",
        )
    try:
        return SyslogReplayMode(selected)
    except ValueError as cause:
        raise WorkbenchServiceError(
            "SYSLOG_REPLAY_MODE_INVALID", "Syslog 생성 모드가 올바르지 않습니다."
        ) from cause


def _required_path(value: str, label: str) -> Path:
    text = _required_text(value, label)
    path = Path(text).expanduser().resolve()
    if not path.is_file():
        raise WorkbenchServiceError("SYSLOG_TLS_FILE_INVALID", f"{label} 파일을 찾을 수 없습니다.")
    return path


def _tls_client_context(
    *,
    certificate_path: str,
    private_key_path: str,
    trust_store_path: str,
    cipher: str,
) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.maximum_version = ssl.TLSVersion.TLSv1_2
    context.set_ciphers(_required_text(cipher, "cipher"))
    context.load_verify_locations(
        cafile=str(_required_path(trust_store_path, "server trust store"))
    )
    context.load_cert_chain(
        certfile=str(_required_path(certificate_path, "client certificate")),
        keyfile=str(_required_path(private_key_path, "client private key")),
    )
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    return context


def _safe_error(cause: Exception) -> tuple[str, str]:
    if isinstance(cause, WorkbenchServiceError):
        return cause.code, str(cause)
    if isinstance(cause, SyslogGeneratorError):
        return cause.code, str(cause)
    if isinstance(cause, ssl.SSLError | ConnectionError | OSError):
        return "SYSLOG_TRANSPORT_FAILED", "Syslog 전송 또는 수신기 시작에 실패했습니다."
    return "SYSLOG_OPERATION_FAILED", "Syslog 작업을 완료하지 못했습니다."


def _required_text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise WorkbenchServiceError("SYSLOG_INPUT_INVALID", f"{label} 값이 올바르지 않습니다.")
    return value


def _timezone_offset_minutes(timezone_name: str) -> int:
    try:
        zone = ZoneInfo(timezone_name)
    except ZoneInfoNotFoundError:
        # Windows does not ship Python's IANA tzdata. The desktop runtime already
        # depends on Qt, whose timezone database provides the same current offset.
        try:
            from PySide6.QtCore import QDateTime, QTimeZone

            zone = QTimeZone(timezone_name.encode("utf-8"))
            if zone.isValid():
                return zone.offsetFromUtc(QDateTime.currentDateTimeUtc()) // 60
        except (ImportError, RuntimeError, UnicodeError):
            pass
        raise WorkbenchServiceError(
            "SYSLOG_TIMEZONE_INVALID", "프로젝트 시간대를 불러올 수 없습니다."
        ) from None
    offset = datetime.now(UTC).astimezone(zone).utcoffset()
    return 0 if offset is None else int(offset.total_seconds() // 60)


def _canonical_json(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode(
        "utf-8"
    )
