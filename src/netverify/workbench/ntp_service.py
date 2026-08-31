"""Product-facing NTPv4 query and loopback virtual-clock responder workflows."""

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
from netverify.ntp import (
    NtpClient,
    NtpClientConfig,
    NtpClientError,
    NtpResponder,
    NtpResponderConfig,
    NtpVirtualClockProfile,
)
from netverify.security import (
    EvidenceProtectionService,
    SecretAccessGrant,
    SecretAccessPurpose,
)
from netverify.storage import new_uuid7
from netverify.windows import PowerShellWindowsPreflightInspector, WindowsPreflightService

from .netconf_service import WorkbenchServiceError

_RECEIPT_SCHEMA = "ntp-workbench-receipt/v1"
_EVIDENCE_SCHEMA = "ntp-workbench-evidence/v1"
_MAX_RECEIPTS = 10_000
_MAX_LEDGER_ITEMS = 200


class _AsyncRuntime:
    def __init__(self) -> None:
        self._ready = threading.Event()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread = threading.Thread(
            target=self._run,
            name="netverify-ntp-runtime",
            daemon=True,
        )
        self._thread.start()
        if not self._ready.wait(timeout=5):
            raise RuntimeError("NTP async runtime did not start")

    def submit(self, operation: Coroutine[Any, Any, Any], *, timeout: float = 45.0) -> Any:
        loop = self._loop
        if loop is None or not loop.is_running():
            operation.close()
            raise RuntimeError("NTP async runtime is not running")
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
                "NTP_RECEIPT_NOT_FOUND", "NTP 실행 기록을 찾을 수 없습니다.", status=404
            ) from cause
        except (OSError, UnicodeError, json.JSONDecodeError) as cause:
            raise WorkbenchServiceError(
                "NTP_RECEIPT_INVALID", "NTP 실행 기록을 읽을 수 없습니다."
            ) from cause
        if not isinstance(payload, dict) or payload.get("schema_version") != _RECEIPT_SCHEMA:
            raise WorkbenchServiceError(
                "NTP_RECEIPT_INVALID", "NTP 실행 기록 형식이 올바르지 않습니다."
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
                "NTP_RECEIPT_ID_INVALID", "NTP 실행 기록 ID가 올바르지 않습니다."
            )
        path = (self._root / f"{receipt_id}.json").resolve()
        if path.parent != self._root:
            raise WorkbenchServiceError(
                "NTP_RECEIPT_ID_INVALID", "NTP 실행 기록 경로가 올바르지 않습니다."
            )
        return path


@dataclass(slots=True)
class _Responder:
    responder_id: str
    project_id: str
    started_at_ns: int
    responder: NtpResponder


class NtpWorkbenchService:
    """Own remote-capable NTP queries and loopback responders with evidence."""

    def __init__(
        self,
        inventory: ProjectDeviceService,
        protection: EvidenceProtectionService,
        receipts_root: Path,
    ) -> None:
        self._inventory = inventory
        self._protection = protection
        self._receipts = _ReceiptStore(receipts_root)
        self._async = _AsyncRuntime()
        self._windows_preflight = WindowsPreflightService(
            PowerShellWindowsPreflightInspector()
        )
        self._responders: dict[str, _Responder] = {}
        self._closed = False

    def start_responder(
        self,
        *,
        project_id: str,
        host: str,
        client_cidrs: tuple[str, ...],
        port: int,
        lease_seconds: int,
        max_requests_per_second: int,
        offset_ns: int,
        drift_ppb: int,
        jitter_ns: int,
        jitter_seed: int,
        stratum: int,
        leap_indicator: int,
        kiss_code: str | None,
        response_delay_ms: float,
        drop_every_n: int,
        malformed_every_n: int,
        lab_opt_in: bool,
    ) -> dict[str, object]:
        self._require_open()
        self._project(project_id)
        if not lab_opt_in:
            raise WorkbenchServiceError(
                "NTP_LAB_OPT_IN_REQUIRED",
                "루프백 NTP responder 시작에는 Lab 대상 동의가 필요합니다.",
            )
        normalized_kiss = None if kiss_code is None or not kiss_code.strip() else kiss_code.strip()
        try:
            config = NtpResponderConfig(
                host=host,
                port=port,
                client_cidrs=client_cidrs,
                lease_seconds=lease_seconds,
                max_requests_per_second=max_requests_per_second,
            )
            profile = NtpVirtualClockProfile(
                offset_ns=offset_ns,
                drift_ppb=drift_ppb,
                jitter_ns=jitter_ns,
                jitter_seed=jitter_seed,
                stratum=stratum,
                leap_indicator=leap_indicator,
                kiss_code=normalized_kiss,
                response_delay_seconds=response_delay_ms / 1_000,
                drop_every_n=drop_every_n,
                malformed_every_n=malformed_every_n,
            )
            return self._async.submit(
                self._start_responder_async(project_id, config=config, profile=profile)
            )
        except WorkbenchServiceError:
            raise
        except (TypeError, ValueError) as cause:
            raise WorkbenchServiceError("NTP_PROFILE_INVALID", str(cause)) from cause
        except Exception as cause:
            code = getattr(cause, "code", "NTP_RESPONDER_START_FAILED")
            message = getattr(cause, "message", "NTP responder를 시작하지 못했습니다.")
            raise WorkbenchServiceError(str(code), str(message), status=502) from cause

    async def _start_responder_async(
        self,
        project_id: str,
        *,
        config: NtpResponderConfig,
        profile: NtpVirtualClockProfile,
    ) -> dict[str, object]:
        responder = NtpResponder(
            config,
            profile,
            preflight_service=self._windows_preflight,
        )
        await responder.start()
        record = _Responder(new_uuid7(), project_id, time.time_ns(), responder)
        self._responders[record.responder_id] = record
        return _responder_json(record)

    def list_responders(self, project_id: str) -> tuple[dict[str, object], ...]:
        self._require_open()
        self._project(project_id)
        return self._async.submit(self._list_responders_async(project_id))

    async def _list_responders_async(self, project_id: str) -> tuple[dict[str, object], ...]:
        return tuple(
            _responder_json(record)
            for record in self._responders.values()
            if record.project_id == project_id
        )

    def stop_responder(self, responder_id: str) -> dict[str, object]:
        self._require_open()
        try:
            return self._async.submit(
                self._stop_responder_async(_text(responder_id, "responder_id"))
            )
        except WorkbenchServiceError:
            raise
        except Exception as cause:
            raise WorkbenchServiceError(
                "NTP_RESPONDER_STOP_FAILED",
                "NTP responder를 완전히 중지하지 못했습니다.",
                status=502,
            ) from cause

    async def _stop_responder_async(self, responder_id: str) -> dict[str, object]:
        try:
            record = self._responders.pop(responder_id)
        except KeyError as cause:
            raise WorkbenchServiceError(
                "NTP_RESPONDER_NOT_FOUND", "실행 중인 NTP responder를 찾을 수 없습니다.", status=404
            ) from cause
        await record.responder.close()
        return {**_responder_json(record), "state": "STOPPED"}

    def query(
        self,
        *,
        project_id: str,
        server_host: str,
        server_port: int,
        sample_count: int,
        timeout_seconds: float,
        max_retries: int,
        sample_interval_seconds: float,
    ) -> dict[str, object]:
        self._require_open()
        self._project(project_id)
        host = _ntp_target_ip(server_host)
        if not 1 <= server_port <= 65_535:
            raise WorkbenchServiceError("NTP_PORT_INVALID", "NTP 대상 포트가 올바르지 않습니다.")
        if not 1 <= sample_count <= 99 or sample_count % 2 == 0:
            raise WorkbenchServiceError(
                "NTP_SAMPLE_COUNT_INVALID", "NTP 샘플 수는 1~99 범위의 홀수여야 합니다."
            )
        if not 0.01 <= timeout_seconds <= 10:
            raise WorkbenchServiceError(
                "NTP_TIMEOUT_INVALID", "NTP timeout은 0.01~10초여야 합니다."
            )
        if not 0 <= max_retries <= 5:
            raise WorkbenchServiceError("NTP_RETRY_INVALID", "NTP 재시도 횟수는 0~5여야 합니다.")
        if not 0 <= sample_interval_seconds <= 5:
            raise WorkbenchServiceError("NTP_INTERVAL_INVALID", "NTP 샘플 간격은 0~5초여야 합니다.")
        estimated_seconds = (
            sample_count * timeout_seconds * (max_retries + 1)
            + (sample_count - 1) * sample_interval_seconds
        )
        if estimated_seconds > 30:
            raise WorkbenchServiceError(
                "NTP_QUERY_DURATION_INVALID",
                "NTP 질의의 최악 실행 시간은 30초 이하여야 합니다.",
            )
        try:
            result = self._async.submit(
                self._query_async(
                    server_host=host,
                    server_port=server_port,
                    sample_count=sample_count,
                    timeout_seconds=timeout_seconds,
                    max_retries=max_retries,
                    sample_interval_seconds=sample_interval_seconds,
                ),
                timeout=max(15, estimated_seconds + 5),
            )
        except NtpClientError as cause:
            raise WorkbenchServiceError(cause.code.upper(), cause.message, status=502) from cause
        except Exception as cause:
            raise WorkbenchServiceError(
                "NTP_QUERY_FAILED", "NTP 질의를 완료하지 못했습니다.", status=502
            ) from cause
        request = {
            "server_host": host,
            "server_port": server_port,
            "sample_count": sample_count,
            "timeout_seconds": timeout_seconds,
            "max_retries": max_retries,
            "sample_interval_seconds": sample_interval_seconds,
        }
        return self._commit_receipt(
            project_id=project_id,
            endpoint=f"{host}:{server_port}",
            request=request,
            result=result,
        )

    async def _query_async(
        self,
        *,
        server_host: str,
        server_port: int,
        sample_count: int,
        timeout_seconds: float,
        max_retries: int,
        sample_interval_seconds: float,
    ) -> dict[str, object]:
        client = NtpClient(
            NtpClientConfig(
                server_host=server_host,
                server_port=server_port,
                local_host="0.0.0.0",
                timeout_seconds=timeout_seconds,
                max_retries=max_retries,
                sample_count=sample_count,
                sample_interval_seconds=sample_interval_seconds,
                calibration_samples=8,
            )
        )
        started_at_ns = time.time_ns()
        query = await client.query()
        ended_at_ns = time.time_ns()
        return {
            "query": _json_value(asdict(query)),
            "mutation_boundary": _json_value(asdict(client.mutation_boundary)),
            "started_at_ns": started_at_ns,
            "ended_at_ns": ended_at_ns,
        }

    def list_receipts(self, project_id: str | None = None) -> tuple[dict[str, Any], ...]:
        return self._receipts.list(project_id)

    def receipt_evidence(self, receipt_id: str) -> dict[str, Any]:
        receipt = self._receipts.get(receipt_id)
        artifact_id = receipt.get("artifact_id")
        if not isinstance(artifact_id, str) or not artifact_id:
            raise WorkbenchServiceError(
                "NTP_EVIDENCE_UNAVAILABLE", "보호된 NTP 증적이 없습니다.", status=404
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
                "NTP_EVIDENCE_INVALID", "보호된 NTP 증적을 읽을 수 없습니다."
            ) from cause
        if not isinstance(payload, dict):
            raise WorkbenchServiceError(
                "NTP_EVIDENCE_INVALID", "보호된 NTP 증적 형식이 올바르지 않습니다."
            )
        return payload

    def close(self) -> None:
        if self._closed:
            return
        try:
            self._async.submit(self._close_responders_async())
        finally:
            self._async.close()
            self._closed = True

    async def _close_responders_async(self) -> None:
        for responder_id in tuple(self._responders):
            await self._stop_responder_async(responder_id)

    def _project(self, project_id: str) -> None:
        if self._inventory.get_project(_text(project_id, "project_id")) is None:
            raise WorkbenchServiceError(
                "PROJECT_NOT_FOUND", "선택한 프로젝트를 찾을 수 없습니다.", status=404
            )

    def _require_open(self) -> None:
        if self._closed:
            raise WorkbenchServiceError(
                "NTP_RUNTIME_CLOSED", "NTP 런타임이 종료되었습니다.", status=503
            )

    def _commit_receipt(
        self,
        *,
        project_id: str,
        endpoint: str,
        request: dict[str, object],
        result: dict[str, object],
    ) -> dict[str, object]:
        started_at_ns = int(result["started_at_ns"])
        ended_at_ns = int(result["ended_at_ns"])
        query = result.get("query", {})
        valid_samples = query.get("valid_sample_count", 0) if isinstance(query, dict) else 0
        status = "PASSED" if int(valid_samples) > 0 else "INCONCLUSIVE"
        receipt_id = new_uuid7()
        metadata: dict[str, object] = {
            "schema_version": _RECEIPT_SCHEMA,
            "receipt_id": receipt_id,
            "project_id": project_id,
            "device_id": None,
            "device_name": "local-ntp-responder",
            "endpoint_id": None,
            "endpoint": endpoint,
            "protocol": "ntp",
            "operation": "query",
            "status": status,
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
            metadata["error_code"] = "NTP_EVIDENCE_COMMIT_FAILED"
            metadata["error_message"] = "NTP 질의는 끝났지만 보호 증적 저장에 실패했습니다."
        metadata["artifact_id"] = artifact_id or None
        self._receipts.save(metadata)
        return {**metadata, "result": result}


def _responder_json(record: _Responder) -> dict[str, object]:
    responder = record.responder
    return {
        "responder_id": record.responder_id,
        "project_id": record.project_id,
        "host": responder.endpoint[0],
        "port": responder.endpoint[1],
        "started_at_ns": record.started_at_ns,
        "state": "RUNNING",
        "lease_id": responder.lease_id,
        "profile": _json_value(responder.profile.manifest),
        "profile_sha256": responder.profile.profile_sha256,
        "preflight": _json_value(asdict(responder.preflight_receipt)),
        "stats": _json_value(asdict(responder.stats)),
        "ledger": _json_value([asdict(item) for item in responder.ledger[-_MAX_LEDGER_ITEMS:]]),
    }


def _ntp_target_ip(value: object) -> str:
    text = _text(value, "server_host")
    try:
        address = ipaddress.ip_address(text)
    except ValueError as cause:
        raise WorkbenchServiceError(
            "NTP_HOST_INVALID", "NTP 대상은 IP 리터럴이어야 합니다."
        ) from cause
    if (
        address.version != 4
        or address.is_unspecified
        or address.is_multicast
        or address == ipaddress.IPv4Address("255.255.255.255")
    ):
        raise WorkbenchServiceError(
            "NTP_TARGET_INVALID",
            "NTP 대상은 루프백 또는 실제 Lab 장비의 단일 IPv4 주소여야 합니다.",
        )
    return str(address)


def _text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise WorkbenchServiceError("NTP_INPUT_INVALID", f"{label} 값이 올바르지 않습니다.")
    return value


def _json_value(value: object) -> object:
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, dict):
        return {str(key): _json_value(item) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [_json_value(item) for item in value]
    return value


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        _json_value(value),
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
