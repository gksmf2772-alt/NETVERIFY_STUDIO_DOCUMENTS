"""Product-facing canonical observation import and read-only DuckDB analytics."""

from __future__ import annotations

import json
import hashlib
import os
import threading
import time
import uuid
from collections import defaultdict
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from netverify.engine import ProjectDeviceService
from netverify.storage.duckdb_query import (
    DuckDbObservationQueryService,
    ObservationAnalyticsQuery,
    ObservationQueryCursor,
)
from netverify.storage.backup import ClosedBackupError, ClosedBackupManager
from netverify.storage.parquet_codec import ParquetSegmentCodec
from netverify.storage.retention import RetentionManager, RetentionPolicy
from netverify.storage.portability import (
    WorkspacePortabilityError,
    WorkspacePortabilityService,
)
from netverify.storage.segment_writer import SegmentCatalog, SegmentedIngestWriter
from netverify.storage.segmented_ingest import (
    CanonicalObservationRow,
    IngestProtocol,
    SegmentedIngestError,
    canonical_row_bytes,
    canonical_row_from_bytes,
)
from netverify.storage import BulkObservation, BulkObservationStore, new_uuid7

from .netconf_service import WorkbenchServiceError

_MAX_IMPORT_BYTES = 16 * 1024 * 1024
_MAX_IMPORT_ROWS = 10_000
_MAX_PAGE_ROWS = 500
_MAX_SYNC_ROWS = 10_000
_SYNC_PAGE_ROWS = 200
_SYNC_PROTOCOLS = ("syslog", "flow")
_SYNC_SCHEMA = "netverify-analytics-sync-state/v1"
_RETENTION_APPROVAL_TTL_NS = 300_000_000_000
_BACKUP_TERMINAL_STATES = frozenset({"SUCCEEDED", "FAILED"})
_PORTABILITY_APPROVAL_TTL_NS = 300_000_000_000


class AnalyticsWorkbenchService:
    """Own the local Parquet catalog while exposing no caller-supplied SQL."""

    def __init__(
        self,
        inventory: ProjectDeviceService,
        observation_store: BulkObservationStore,
        workspace_root: Path | str,
    ) -> None:
        if not isinstance(inventory, ProjectDeviceService):
            raise TypeError("inventory must implement ProjectDeviceService")
        if not isinstance(observation_store, BulkObservationStore):
            raise TypeError("observation_store must implement BulkObservationStore")
        root = Path(workspace_root).resolve()
        root.mkdir(parents=True, exist_ok=True)
        self._inventory = inventory
        self._observations = observation_store
        self._root = root
        self._sync_state_path = root / "sync-state.json"
        self._operation_lock = threading.RLock()
        self._backup_job_lock = threading.Lock()
        self._backup_jobs: dict[str, dict[str, object]] = {}
        self._backup_thread: threading.Thread | None = None
        self._portability_job_lock = threading.Lock()
        self._portability_jobs: dict[str, dict[str, object]] = {}
        self._portability_thread: threading.Thread | None = None
        with SegmentCatalog(root / "segments.sqlite3") as catalog:
            with SegmentedIngestWriter(
                root,
                catalog=catalog,
                codec=ParquetSegmentCodec(),
            ) as writer:
                writer.recover()
        self._closed = False

    def close(self) -> None:
        if self._closed:
            return
        with self._backup_job_lock:
            thread = self._backup_thread
        if thread is not None and thread.is_alive():
            thread.join()
        with self._portability_job_lock:
            portability_thread = self._portability_thread
        if portability_thread is not None and portability_thread.is_alive():
            portability_thread.join()
        self._closed = True

    def sync_observations(
        self,
        *,
        project_id: str,
        protocols: tuple[str, ...],
        max_rows: int,
    ) -> dict[str, object]:
        inventory = self._require_project(project_id)
        selected = tuple(value.strip().casefold() for value in protocols)
        if not selected or len(set(selected)) != len(selected) or any(
            value not in _SYNC_PROTOCOLS for value in selected
        ):
            raise WorkbenchServiceError(
                "ANALYTICS_SYNC_PROTOCOL_INVALID",
                "동기화 프로토콜은 중복 없는 syslog 또는 flow 목록이어야 합니다.",
            )
        if isinstance(max_rows, bool) or not isinstance(max_rows, int) or not 1 <= max_rows <= _MAX_SYNC_ROWS:
            raise WorkbenchServiceError(
                "ANALYTICS_SYNC_LIMIT_INVALID", "한 번에 1~10,000행을 동기화할 수 있습니다."
            )
        with self._operation_lock:
            state = self._load_sync_state()
            projects = state.setdefault("projects", {})
            project_state = projects.setdefault(project_id, {})
            remaining = max_rows
            results: list[dict[str, object]] = []
            for protocol in selected:
                if remaining <= 0:
                    results.append(
                        self._sync_result(protocol, project_state.get(protocol), 0, (), True)
                    )
                    continue
                result = self._sync_protocol(
                    inventory,
                    project_id=project_id,
                    protocol=protocol,
                    after_id=project_state.get(protocol),
                    max_rows=remaining,
                )
                imported = int(result["row_count"])
                remaining -= imported
                cursor = result.get("cursor")
                if isinstance(cursor, str):
                    project_state[protocol] = cursor
                    self._save_sync_state(state)
                results.append(result)
            return {
                "schema_version": "netverify-analytics-sync/v1",
                "project_id": project_id,
                "requested_protocols": list(selected),
                "row_count": sum(int(item["row_count"]) for item in results),
                "segment_count": sum(int(item["segment_count"]) for item in results),
                "has_more": any(bool(item["has_more"]) for item in results),
                "sources": results,
                "identity_policy": "inventory-host-match-or-derived-v1",
                "clock_policy": "repository-received-time-with-monotonic-unavailable-v1",
            }

    def sync_status(self, *, project_id: str) -> dict[str, object]:
        self._require_project(project_id)
        with self._operation_lock:
            state = self._load_sync_state()
            project_state = state.get("projects", {}).get(project_id, {})
        return {
            "schema_version": "netverify-analytics-sync-status/v1",
            "project_id": project_id,
            "sources": [
                {"protocol": protocol, "cursor": project_state.get(protocol)}
                for protocol in _SYNC_PROTOCOLS
            ],
        }

    def _sync_protocol(
        self,
        inventory: object,
        *,
        project_id: str,
        protocol: str,
        after_id: object,
        max_rows: int,
    ) -> dict[str, object]:
        cursor = after_id if isinstance(after_id, str) else None
        imported = 0
        segment_ids: list[str] = []
        resumed_segments = 0
        with SegmentCatalog(self._root / "segments.sqlite3") as catalog:
            with SegmentedIngestWriter(
                self._root,
                catalog=catalog,
                codec=ParquetSegmentCodec(),
            ) as writer:
                while imported < max_rows:
                    request_limit = min(_SYNC_PAGE_ROWS, max_rows - imported)
                    records = self._observations.list_observations(
                        project_id,
                        protocol=protocol,
                        after_id=cursor,
                        limit=request_limit,
                    )
                    if not records:
                        break
                    rows = tuple(
                        self._canonical_observation(
                            inventory,
                            observation,
                            protocol=protocol,
                            segment_sequence=index,
                        )
                        for index, observation in enumerate(records)
                    )
                    groups: dict[tuple[object, ...], list[CanonicalObservationRow]] = defaultdict(list)
                    for row in rows:
                        received = datetime.fromtimestamp(
                            row.received_at_ns / 1_000_000_000, tz=UTC
                        )
                        groups[
                            (
                                row.protocol,
                                row.run_id,
                                row.worker_generation,
                                received.date().isoformat(),
                                received.hour,
                            )
                        ].append(row)
                    for group in groups.values():
                        result = writer.publish(group[0].row_id, group)
                        segment_ids.append(result.segment.preparation.segment_id)
                        resumed_segments += int(result.resumed)
                    cursor = records[-1].id
                    imported += len(records)
                    if len(records) < request_limit:
                        break
        has_more = bool(
            cursor
            and self._observations.list_observations(
                project_id,
                protocol=protocol,
                after_id=cursor,
                limit=1,
            )
        )
        return self._sync_result(
            protocol,
            cursor,
            imported,
            tuple(segment_ids),
            has_more,
            resumed_segments=resumed_segments,
        )

    def _canonical_observation(
        self,
        inventory: object,
        observation: BulkObservation,
        *,
        protocol: str,
        segment_sequence: int,
    ) -> CanonicalObservationRow:
        try:
            payload = json.loads(observation.payload_json)
        except json.JSONDecodeError as error:
            raise WorkbenchServiceError(
                "ANALYTICS_SYNC_PAYLOAD_INVALID",
                "SQLite observation payload가 유효한 JSON이 아닙니다.",
            ) from error
        if not isinstance(payload, dict):
            raise WorkbenchServiceError(
                "ANALYTICS_SYNC_PAYLOAD_INVALID",
                "SQLite observation payload는 JSON 객체여야 합니다.",
            )
        source_host = str(
            payload.get("exporter_address")
            or payload.get("source_host")
            or "unresolved"
        )
        devices = getattr(inventory, "devices", ())
        matching_devices = [
            item.device.id
            for item in devices
            if getattr(item.device, "mgmt_host", None) == source_host
        ]
        device_id = (
            matching_devices[0]
            if len(matching_devices) == 1
            else _derived_uuid7(observation.project_id, f"{protocol}:device:{source_host}")
        )
        listener_value = payload.get("collector_id")
        listener_id = (
            listener_value
            if isinstance(listener_value, str) and _is_uuid7(listener_value)
            else _derived_uuid7(
                observation.project_id,
                f"{protocol}:listener:{source_host}:{payload.get('transport', '')}",
            )
        )
        try:
            return CanonicalObservationRow.from_bulk_observation(
                observation,
                run_id=_derived_uuid7(
                    observation.project_id, f"{protocol}:repository-stream"
                ),
                device_id=device_id,
                listener_id=listener_id,
                worker_instance_id=_derived_uuid7(
                    observation.project_id, "analytics-sync-worker"
                ),
                worker_generation=0,
                source_at_ns=_source_timestamp_ns(payload.get("source_timestamp")),
                monotonic_ns=0,
                source_sequence=uuid.UUID(observation.id).int & ((1 << 63) - 1),
                segment_sequence=segment_sequence,
            )
        except (TypeError, ValueError, SegmentedIngestError) as error:
            code = str(getattr(error, "code", "ANALYTICS_SYNC_ROW_INVALID"))
            raise WorkbenchServiceError(code, str(error)) from None

    @staticmethod
    def _sync_result(
        protocol: str,
        cursor: object,
        row_count: int,
        segment_ids: tuple[str, ...],
        has_more: bool,
        *,
        resumed_segments: int = 0,
    ) -> dict[str, object]:
        return {
            "protocol": protocol,
            "cursor": cursor if isinstance(cursor, str) else None,
            "row_count": row_count,
            "segment_count": len(segment_ids),
            "segment_ids": list(segment_ids),
            "resumed_segment_count": resumed_segments,
            "has_more": has_more,
        }

    def _load_sync_state(self) -> dict[str, Any]:
        if not self._sync_state_path.exists():
            return {"schema_version": _SYNC_SCHEMA, "projects": {}}
        try:
            value = json.loads(self._sync_state_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as error:
            raise WorkbenchServiceError(
                "ANALYTICS_SYNC_STATE_INVALID", "저장 분석 동기화 상태를 읽을 수 없습니다."
            ) from error
        if (
            not isinstance(value, dict)
            or value.get("schema_version") != _SYNC_SCHEMA
            or not isinstance(value.get("projects"), dict)
        ):
            raise WorkbenchServiceError(
                "ANALYTICS_SYNC_STATE_INVALID", "저장 분석 동기화 상태 형식이 올바르지 않습니다."
            )
        return value

    def _save_sync_state(self, state: dict[str, Any]) -> None:
        content = json.dumps(
            state,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        temporary = self._sync_state_path.with_name(
            f".{self._sync_state_path.name}.{os.getpid()}.partial"
        )
        try:
            with temporary.open("xb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self._sync_state_path)
        finally:
            temporary.unlink(missing_ok=True)

    def import_jsonl(self, *, project_id: str, content: str) -> dict[str, object]:
        with self._operation_lock:
            return self._import_jsonl_unlocked(project_id=project_id, content=content)

    def _import_jsonl_unlocked(self, *, project_id: str, content: str) -> dict[str, object]:
        self._require_project(project_id)
        if not isinstance(content, str) or not content.strip():
            raise WorkbenchServiceError(
                "ANALYTICS_IMPORT_EMPTY", "Canonical JSONL 파일에 데이터가 없습니다."
            )
        encoded = content.encode("utf-8")
        if len(encoded) > _MAX_IMPORT_BYTES:
            raise WorkbenchServiceError(
                "ANALYTICS_IMPORT_TOO_LARGE", "Canonical JSONL 파일은 최대 16 MiB입니다."
            )
        rows: list[CanonicalObservationRow] = []
        for line_number, raw_line in enumerate(encoded.splitlines(), start=1):
            if not raw_line.strip():
                continue
            if len(rows) >= _MAX_IMPORT_ROWS:
                raise WorkbenchServiceError(
                    "ANALYTICS_IMPORT_ROW_LIMIT", "한 번에 최대 10,000행을 가져올 수 있습니다."
                )
            try:
                row = canonical_row_from_bytes(raw_line)
            except SegmentedIngestError as error:
                raise WorkbenchServiceError(
                    error.code,
                    f"Canonical JSONL {line_number}행이 올바르지 않습니다: {error}",
                ) from None
            if row.project_id != project_id:
                raise WorkbenchServiceError(
                    "ANALYTICS_IMPORT_PROJECT_MISMATCH",
                    f"Canonical JSONL {line_number}행의 project_id가 선택 프로젝트와 다릅니다.",
                )
            rows.append(row)
        if not rows:
            raise WorkbenchServiceError(
                "ANALYTICS_IMPORT_EMPTY", "Canonical JSONL 파일에 유효한 행이 없습니다."
            )

        groups: dict[tuple[object, ...], list[CanonicalObservationRow]] = defaultdict(list)
        for row in rows:
            received = datetime.fromtimestamp(row.received_at_ns / 1_000_000_000, tz=UTC)
            groups[
                (
                    row.protocol,
                    row.run_id,
                    row.worker_generation,
                    received.date().isoformat(),
                    received.hour,
                )
            ].append(row)
        segment_ids: list[str] = []
        byte_count = 0
        try:
            with SegmentCatalog(self._root / "segments.sqlite3") as catalog:
                with SegmentedIngestWriter(
                    self._root,
                    catalog=catalog,
                    codec=ParquetSegmentCodec(),
                ) as writer:
                    for group in groups.values():
                        result = writer.publish(new_uuid7(), group)
                        segment_ids.append(result.segment.preparation.segment_id)
                        byte_count += int(result.segment.byte_count or 0)
        except SegmentedIngestError as error:
            raise WorkbenchServiceError(error.code, str(error)) from None
        return {
            "schema_version": "netverify-analytics-import/v1",
            "project_id": project_id,
            "row_count": len(rows),
            "segment_count": len(segment_ids),
            "segment_ids": segment_ids,
            "parquet_byte_count": byte_count,
            "protocols": sorted({row.protocol.value for row in rows}),
        }

    def query(
        self,
        *,
        project_id: str,
        run_ids: tuple[str, ...] = (),
        protocols: tuple[str, ...] = (),
        device_ids: tuple[str, ...] = (),
        schema_versions: tuple[int, ...] = (),
        received_at_start_ns: int | None = None,
        received_at_end_ns: int | None = None,
        after_received_at_ns: int | None = None,
        after_event_id: str | None = None,
        limit: int = 200,
    ) -> dict[str, object]:
        with self._operation_lock:
            return self._query_unlocked(
                project_id=project_id,
                run_ids=run_ids,
                protocols=protocols,
                device_ids=device_ids,
                schema_versions=schema_versions,
                received_at_start_ns=received_at_start_ns,
                received_at_end_ns=received_at_end_ns,
                after_received_at_ns=after_received_at_ns,
                after_event_id=after_event_id,
                limit=limit,
            )

    def _query_unlocked(
        self,
        *,
        project_id: str,
        run_ids: tuple[str, ...] = (),
        protocols: tuple[str, ...] = (),
        device_ids: tuple[str, ...] = (),
        schema_versions: tuple[int, ...] = (),
        received_at_start_ns: int | None = None,
        received_at_end_ns: int | None = None,
        after_received_at_ns: int | None = None,
        after_event_id: str | None = None,
        limit: int = 200,
    ) -> dict[str, object]:
        self._require_project(project_id)
        if limit > _MAX_PAGE_ROWS:
            raise WorkbenchServiceError(
                "ANALYTICS_PAGE_LIMIT", "GUI 조회 페이지는 최대 500행입니다."
            )
        try:
            selected_protocols = tuple(IngestProtocol(value.upper()) for value in protocols)
            cursor = None
            if after_received_at_ns is not None or after_event_id is not None:
                if after_received_at_ns is None or after_event_id is None:
                    raise ValueError("cursor fields must be supplied together")
                cursor = ObservationQueryCursor(after_received_at_ns, after_event_id)
            request = ObservationAnalyticsQuery(
                project_id=project_id,
                run_ids=run_ids,
                protocols=selected_protocols,
                device_ids=device_ids,
                schema_versions=schema_versions,
                received_at_start_ns=received_at_start_ns,
                received_at_end_ns=received_at_end_ns,
                after=cursor,
                limit=limit,
            )
            with SegmentCatalog(self._root / "segments.sqlite3") as catalog:
                result = DuckDbObservationQueryService(
                    self._root, catalog=catalog
                ).query(request)
        except (TypeError, ValueError) as error:
            raise WorkbenchServiceError("ANALYTICS_QUERY_INVALID", str(error)) from None
        except SegmentedIngestError as error:
            raise WorkbenchServiceError(error.code, str(error)) from None
        return {
            "schema_version": "netverify-analytics-page/v1",
            "items": [self._observation_json(item) for item in result.observations],
            "evidence": self._evidence_json(result.evidence),
        }

    def preflight_retention(self, *, days: int, byte_quota: int) -> dict[str, object]:
        with self._operation_lock:
            return self._preflight_retention_unlocked(days=days, byte_quota=byte_quota)

    def _preflight_retention_unlocked(
        self, *, days: int, byte_quota: int
    ) -> dict[str, object]:
        try:
            policy = RetentionPolicy(days=days, byte_quota=byte_quota)
            previewed_at_ns = time.time_ns()
            preview = RetentionManager(
                self._root, catalog_path=self._root / "segments.sqlite3"
            ).preview(policy, now_ns=previewed_at_ns)
        except (TypeError, ValueError) as error:
            raise WorkbenchServiceError("RETENTION_POLICY_INVALID", str(error)) from None
        except SegmentedIngestError as error:
            raise WorkbenchServiceError(error.code, str(error)) from None
        expires_at_ns = previewed_at_ns + _RETENTION_APPROVAL_TTL_NS
        approval_binding_hash = self._retention_binding_hash(
            preview.preview_sha256, expires_at_ns
        )
        return {
            "schema_version": "netverify-retention-preflight/v1",
            "policy": {"days": days, "byte_quota": byte_quota},
            "previewed_at_ns": previewed_at_ns,
            "expires_at_ns": expires_at_ns,
            "preview_sha256": preview.preview_sha256,
            "approval_binding_hash": approval_binding_hash,
            "candidates": [asdict(item) for item in preview.candidates],
            "protected_segment_ids": list(preview.protected_segment_ids),
            "retained_bytes": preview.retained_bytes,
            "projected_retained_bytes": preview.projected_retained_bytes,
            "quota_satisfied": preview.quota_satisfied,
        }

    def execute_retention(
        self,
        *,
        days: int,
        byte_quota: int,
        previewed_at_ns: int,
        expires_at_ns: int,
        preview_sha256: str,
        approval_binding_hash: str,
        approval_confirmed: bool,
    ) -> dict[str, object]:
        with self._operation_lock:
            return self._execute_retention_unlocked(
                days=days,
                byte_quota=byte_quota,
                previewed_at_ns=previewed_at_ns,
                expires_at_ns=expires_at_ns,
                preview_sha256=preview_sha256,
                approval_binding_hash=approval_binding_hash,
                approval_confirmed=approval_confirmed,
            )

    def _execute_retention_unlocked(
        self,
        *,
        days: int,
        byte_quota: int,
        previewed_at_ns: int,
        expires_at_ns: int,
        preview_sha256: str,
        approval_binding_hash: str,
        approval_confirmed: bool,
    ) -> dict[str, object]:
        if approval_confirmed is not True:
            raise WorkbenchServiceError(
                "RETENTION_APPROVAL_REQUIRED", "삭제 대상 확인 동의가 필요합니다."
            )
        now_ns = time.time_ns()
        if (
            isinstance(previewed_at_ns, bool)
            or not isinstance(previewed_at_ns, int)
            or isinstance(expires_at_ns, bool)
            or not isinstance(expires_at_ns, int)
            or expires_at_ns <= previewed_at_ns
            or expires_at_ns - previewed_at_ns != _RETENTION_APPROVAL_TTL_NS
            or previewed_at_ns > now_ns
            or now_ns > expires_at_ns
        ):
            raise WorkbenchServiceError(
                "RETENTION_APPROVAL_EXPIRED", "사전 계산 승인이 만료되었습니다. 다시 계산하세요."
            )
        expected_binding = self._retention_binding_hash(preview_sha256, expires_at_ns)
        if approval_binding_hash != expected_binding:
            raise WorkbenchServiceError(
                "RETENTION_APPROVAL_MISMATCH", "사전 계산 승인 바인딩이 일치하지 않습니다."
            )
        try:
            policy = RetentionPolicy(days=days, byte_quota=byte_quota)
            manager = RetentionManager(
                self._root, catalog_path=self._root / "segments.sqlite3"
            )
            report = manager.sweep(
                policy,
                now_ns=previewed_at_ns,
                expected_preview_sha256=preview_sha256,
            )
            audit = manager.store.verify_audit_chain()
        except (TypeError, ValueError) as error:
            raise WorkbenchServiceError("RETENTION_POLICY_INVALID", str(error)) from None
        except SegmentedIngestError as error:
            raise WorkbenchServiceError(error.code, str(error)) from None
        result = asdict(report)
        for key in (
            "resumed_sweep_ids",
            "selected_segment_ids",
            "protected_segment_ids",
            "deleted_segment_ids",
        ):
            result[key] = list(result[key])
        return {
            "schema_version": "netverify-retention-execution/v1",
            "report": result,
            "audit_record_count": len(audit),
            "audit_chain_head_sha256": audit[-1].entry_sha256 if audit else None,
        }

    def start_closed_backup(
        self,
        *,
        target_directory: str,
        quiesce_confirmed: bool,
    ) -> dict[str, object]:
        target = target_directory.strip() if isinstance(target_directory, str) else ""
        if not target or target != target_directory or len(target.encode("utf-8")) > 4096:
            raise WorkbenchServiceError(
                "BACKUP_TARGET_INVALID", "백업 대상 경로를 정확히 입력하세요."
            )
        if quiesce_confirmed is not True:
            raise WorkbenchServiceError(
                "BACKUP_QUIESCE_CONFIRMATION_REQUIRED",
                "백업 중 분석 작업 일시 정지에 동의해야 합니다.",
            )
        with self._backup_job_lock:
            if self._closed:
                raise WorkbenchServiceError(
                    "ANALYTICS_SERVICE_CLOSED", "분석 서비스가 종료되었습니다."
                )
            active = next(
                (
                    job
                    for job in self._backup_jobs.values()
                    if str(job.get("state")) not in _BACKUP_TERMINAL_STATES
                ),
                None,
            )
            if active is not None:
                raise WorkbenchServiceError(
                    "BACKUP_ALREADY_RUNNING", "이미 Closed backup이 실행 중입니다.", status=409
                )
            job_id = new_uuid7()
            job: dict[str, object] = {
                "schema_version": "netverify-closed-backup-job/v1",
                "job_id": job_id,
                "state": "QUEUED",
                "target_directory": target,
                "created_at_ns": time.time_ns(),
                "started_at_ns": None,
                "ended_at_ns": None,
                "result": None,
                "error": None,
            }
            self._backup_jobs[job_id] = job
            thread = threading.Thread(
                target=self._run_closed_backup,
                args=(job_id, target),
                name=f"netverify-backup-{job_id}",
                daemon=False,
            )
            self._backup_thread = thread
            thread.start()
            return self._copy_backup_job(job)

    def closed_backup_status(self, job_id: str) -> dict[str, object]:
        with self._backup_job_lock:
            job = self._backup_jobs.get(job_id)
            if job is None:
                raise WorkbenchServiceError(
                    "BACKUP_JOB_NOT_FOUND", "Closed backup 작업을 찾을 수 없습니다.", status=404
                )
            return self._copy_backup_job(job)

    def _run_closed_backup(self, job_id: str, target: str) -> None:
        self._update_backup_job(job_id, state="RUNNING", started_at_ns=time.time_ns())
        try:
            with self._operation_lock:
                manager = ClosedBackupManager(
                    self._root, catalog_path=self._root / "segments.sqlite3"
                )
                report = manager.backup(target, engine_shutdown_confirmed=True)
                audit = manager.store.verify_audit_chain()
            result = asdict(report)
            result["archive_path"] = str(report.archive_path)
            result["destination_path"] = str(report.destination_path)
            result["audit_record_count"] = len(audit)
            result["audit_chain_head_sha256"] = (
                audit[-1].entry_sha256 if audit else None
            )
            self._update_backup_job(
                job_id,
                state="SUCCEEDED",
                ended_at_ns=time.time_ns(),
                result=result,
            )
        except (ClosedBackupError, SegmentedIngestError) as error:
            self._update_backup_job(
                job_id,
                state="FAILED",
                ended_at_ns=time.time_ns(),
                error={
                    "code": error.code,
                    "message": str(error),
                },
            )
        except Exception:
            self._update_backup_job(
                job_id,
                state="FAILED",
                ended_at_ns=time.time_ns(),
                error={
                    "code": "BACKUP_EXECUTION_FAILED",
                    "message": "Closed backup 실행 중 예기치 않은 오류가 발생했습니다.",
                },
            )

    def _update_backup_job(self, job_id: str, **changes: object) -> None:
        with self._backup_job_lock:
            self._backup_jobs[job_id].update(changes)

    @staticmethod
    def _copy_backup_job(job: dict[str, object]) -> dict[str, object]:
        result = job.get("result")
        error = job.get("error")
        return {
            **job,
            "result": dict(result) if isinstance(result, dict) else None,
            "error": dict(error) if isinstance(error, dict) else None,
        }

    def start_portability_preflight(
        self,
        *,
        package_path: str,
        destination_root: str,
    ) -> dict[str, object]:
        package = self._portability_path(package_path, "package_path")
        destination = self._portability_path(destination_root, "destination_root")
        return self._start_portability_job(
            operation="IMPORT_PREFLIGHT",
            package_path=package,
            destination_root=destination,
            approval=None,
        )

    def start_portability_import(
        self,
        *,
        package_path: str,
        destination_root: str,
        expires_at_ns: int,
        approval_binding_hash: str,
        approval_confirmed: bool,
    ) -> dict[str, object]:
        package = self._portability_path(package_path, "package_path")
        destination = self._portability_path(destination_root, "destination_root")
        now_ns = time.time_ns()
        if approval_confirmed is not True:
            raise WorkbenchServiceError(
                "PORTABILITY_APPROVAL_REQUIRED", "가져오기 대상 확인 동의가 필요합니다."
            )
        if (
            isinstance(expires_at_ns, bool)
            or not isinstance(expires_at_ns, int)
            or now_ns > expires_at_ns
            or expires_at_ns - now_ns > _PORTABILITY_APPROVAL_TTL_NS
        ):
            raise WorkbenchServiceError(
                "PORTABILITY_APPROVAL_EXPIRED",
                "가져오기 사전 검사가 만료되었습니다. 다시 검사하세요.",
            )
        if not isinstance(approval_binding_hash, str) or len(approval_binding_hash) != 64:
            raise WorkbenchServiceError(
                "PORTABILITY_APPROVAL_INVALID", "가져오기 승인 바인딩이 올바르지 않습니다."
            )
        return self._start_portability_job(
            operation="IMPORT",
            package_path=package,
            destination_root=destination,
            approval={
                "expires_at_ns": expires_at_ns,
                "approval_binding_hash": approval_binding_hash,
            },
        )

    def portability_job_status(self, job_id: str) -> dict[str, object]:
        with self._portability_job_lock:
            job = self._portability_jobs.get(job_id)
            if job is None:
                raise WorkbenchServiceError(
                    "PORTABILITY_JOB_NOT_FOUND",
                    "Workspace 이동 작업을 찾을 수 없습니다.",
                    status=404,
                )
            return self._copy_portability_job(job)

    def _start_portability_job(
        self,
        *,
        operation: str,
        package_path: str,
        destination_root: str,
        approval: dict[str, object] | None,
    ) -> dict[str, object]:
        with self._portability_job_lock:
            if self._closed:
                raise WorkbenchServiceError(
                    "ANALYTICS_SERVICE_CLOSED", "분석 서비스가 종료되었습니다."
                )
            active = next(
                (
                    job
                    for job in self._portability_jobs.values()
                    if str(job.get("state")) not in _BACKUP_TERMINAL_STATES
                ),
                None,
            )
            if active is not None:
                raise WorkbenchServiceError(
                    "PORTABILITY_JOB_ALREADY_RUNNING",
                    "이미 Workspace 이동 작업이 실행 중입니다.",
                    status=409,
                )
            job_id = new_uuid7()
            job: dict[str, object] = {
                "schema_version": "netverify-portability-job/v1",
                "job_id": job_id,
                "operation": operation,
                "state": "QUEUED",
                "package_path": package_path,
                "destination_root": destination_root,
                "created_at_ns": time.time_ns(),
                "started_at_ns": None,
                "ended_at_ns": None,
                "result": None,
                "error": None,
            }
            self._portability_jobs[job_id] = job
            thread = threading.Thread(
                target=self._run_portability_job,
                args=(job_id, operation, package_path, destination_root, approval),
                name=f"netverify-portability-{job_id}",
                daemon=False,
            )
            self._portability_thread = thread
            thread.start()
            return self._copy_portability_job(job)

    def _run_portability_job(
        self,
        job_id: str,
        operation: str,
        package_path: str,
        destination_root: str,
        approval: dict[str, object] | None,
    ) -> None:
        self._update_portability_job(job_id, state="RUNNING", started_at_ns=time.time_ns())
        try:
            service = WorkspacePortabilityService(repository_path="netverify.sqlite3")
            dry_run = service.dry_run_import(package_path, destination_root)
            if operation == "IMPORT_PREFLIGHT":
                expires_at_ns = time.time_ns() + _PORTABILITY_APPROVAL_TTL_NS
                result = {
                    **asdict(dry_run),
                    "package_path": package_path,
                    "destination_root": destination_root,
                    "expires_at_ns": expires_at_ns,
                    "approval_binding_hash": self._portability_binding_hash(
                        package_path=package_path,
                        destination_root=destination_root,
                        package_sha256=dry_run.package_sha256,
                        package_size_bytes=dry_run.package_size_bytes,
                        expires_at_ns=expires_at_ns,
                    ),
                }
            else:
                if approval is None:
                    raise WorkspacePortabilityError(
                        "PORTABILITY_APPROVAL_INVALID", "workspace import approval is missing"
                    )
                expires_at_ns = int(approval["expires_at_ns"])
                if time.time_ns() > expires_at_ns:
                    raise WorkspacePortabilityError(
                        "PORTABILITY_APPROVAL_EXPIRED", "workspace import approval expired"
                    )
                expected = self._portability_binding_hash(
                    package_path=package_path,
                    destination_root=destination_root,
                    package_sha256=dry_run.package_sha256,
                    package_size_bytes=dry_run.package_size_bytes,
                    expires_at_ns=expires_at_ns,
                )
                if approval.get("approval_binding_hash") != expected:
                    raise WorkspacePortabilityError(
                        "PORTABILITY_APPROVAL_MISMATCH",
                        "workspace package or destination changed after preflight",
                    )
                imported = service.import_workspace(package_path, destination_root)
                result = {
                    **asdict(imported),
                    "destination_root": str(imported.destination_root),
                }
            self._update_portability_job(
                job_id,
                state="SUCCEEDED",
                ended_at_ns=time.time_ns(),
                result=result,
            )
        except (WorkspacePortabilityError, ValueError) as error:
            self._update_portability_job(
                job_id,
                state="FAILED",
                ended_at_ns=time.time_ns(),
                error={
                    "code": getattr(error, "code", "PORTABILITY_REQUEST_INVALID"),
                    "message": str(error),
                },
            )
        except Exception:
            self._update_portability_job(
                job_id,
                state="FAILED",
                ended_at_ns=time.time_ns(),
                error={
                    "code": "PORTABILITY_EXECUTION_FAILED",
                    "message": "Workspace 이동 작업 중 예기치 않은 오류가 발생했습니다.",
                },
            )

    def _update_portability_job(self, job_id: str, **changes: object) -> None:
        with self._portability_job_lock:
            self._portability_jobs[job_id].update(changes)

    @staticmethod
    def _copy_portability_job(job: dict[str, object]) -> dict[str, object]:
        result = job.get("result")
        error = job.get("error")
        return {
            **job,
            "result": dict(result) if isinstance(result, dict) else None,
            "error": dict(error) if isinstance(error, dict) else None,
        }

    @staticmethod
    def _portability_path(value: str, label: str) -> str:
        if (
            not isinstance(value, str)
            or not value
            or value != value.strip()
            or len(value.encode("utf-8")) > 4096
        ):
            raise WorkbenchServiceError(
                "PORTABILITY_PATH_INVALID", f"{label} 경로를 정확히 입력하세요."
            )
        return value

    @staticmethod
    def _portability_binding_hash(
        *,
        package_path: str,
        destination_root: str,
        package_sha256: str,
        package_size_bytes: int,
        expires_at_ns: int,
    ) -> str:
        content = json.dumps(
            {
                "destination_root": destination_root,
                "expires_at_ns": expires_at_ns,
                "package_path": package_path,
                "package_sha256": package_sha256,
                "package_size_bytes": package_size_bytes,
                "schema_version": "netverify-portability-approval/v1",
            },
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        return hashlib.sha256(content).hexdigest()

    def _require_project(self, project_id: str) -> object:
        inventory = self._inventory.get_project_inventory(project_id)
        if inventory is None:
            raise WorkbenchServiceError(
                "PROJECT_NOT_FOUND", "프로젝트를 찾을 수 없습니다.", status=404
            )
        return inventory

    @staticmethod
    def _observation_json(observation: object) -> dict[str, object]:
        item: Any = observation
        row = json.loads(canonical_row_bytes(item.row))
        return {
            **row,
            "segment_id": item.segment_id,
            "segment_content_sha256": item.segment_content_sha256,
            "segment_partition": item.segment_partition,
        }

    @staticmethod
    def _evidence_json(evidence: object) -> dict[str, object]:
        payload = asdict(evidence)
        payload["segment_ids"] = list(payload.get("segment_ids", ()))
        cursor = payload.get("next_cursor")
        if cursor is not None:
            payload["next_cursor"] = dict(cursor)
        return payload

    @staticmethod
    def _retention_binding_hash(preview_sha256: str, expires_at_ns: int) -> str:
        document = json.dumps(
            {
                "expires_at_ns": expires_at_ns,
                "preview_sha256": preview_sha256,
                "schema_version": "netverify-retention-approval/v1",
            },
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        return hashlib.sha256(document).hexdigest()


def _derived_uuid7(project_id: str, role: str) -> str:
    project = uuid.UUID(project_id)
    unix_ms = int(project_id.replace("-", "")[:12], 16)
    digest = hashlib.sha256(f"{project}:{role}".encode("utf-8")).digest()
    random_bits = int.from_bytes(digest[:10], "big") & ((1 << 74) - 1)
    return new_uuid7(unix_ms=unix_ms, random_bits=random_bits)


def _is_uuid7(value: str) -> bool:
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError):
        return False
    return parsed.version == 7 and str(parsed) == value


def _source_timestamp_ns(value: object) -> int | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    timestamp = int(parsed.timestamp() * 1_000_000_000)
    return timestamp if timestamp >= 0 else None
