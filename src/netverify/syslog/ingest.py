"""Syslog parsing and E1 BulkObservationStore ingestion."""

from __future__ import annotations

import ipaddress
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import datetime

from netverify.storage import (
    BulkObservation,
    BulkObservationStore,
    RepositoryError,
    canonical_json,
    new_uuid7,
)

from .parser import SyslogEvent, SyslogIssue, SyslogParser


class SyslogIngestError(RuntimeError):
    def __init__(self, code: str, message: str, *, cause_code: str | None = None) -> None:
        self.code = code
        self.cause_code = cause_code
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class SyslogIngestResult:
    event: SyslogEvent
    observation: BulkObservation


class SyslogIngestService:
    def __init__(
        self,
        project_id: str,
        parser: SyslogParser,
        store: BulkObservationStore,
        *,
        allowed_source_cidrs: tuple[str, ...] | None = None,
        id_factory: Callable[[], str] = new_uuid7,
        clock_ns: Callable[[], int] = time.time_ns,
    ) -> None:
        if not isinstance(project_id, str) or not project_id:
            raise ValueError("project_id must be non-empty")
        if not isinstance(parser, SyslogParser):
            raise TypeError("parser must be SyslogParser")
        if not isinstance(store, BulkObservationStore):
            raise TypeError("store must implement BulkObservationStore")
        if not callable(id_factory) or not callable(clock_ns):
            raise TypeError("id_factory and clock_ns must be callable")
        if allowed_source_cidrs is not None and (
            not isinstance(allowed_source_cidrs, tuple)
            or not allowed_source_cidrs
            or len(allowed_source_cidrs) > 32
        ):
            raise ValueError("allowed_source_cidrs must contain 1 through 32 CIDRs")
        allowed_networks: tuple[ipaddress.IPv4Network, ...] | None = None
        if allowed_source_cidrs is not None:
            networks: list[ipaddress.IPv4Network] = []
            for cidr in allowed_source_cidrs:
                if not isinstance(cidr, str) or not cidr or cidr != cidr.strip():
                    raise ValueError("allowed source CIDRs must be non-empty trimmed strings")
                try:
                    network = ipaddress.ip_network(cidr, strict=False)
                except ValueError as cause:
                    raise ValueError("allowed source CIDR is invalid") from cause
                if not isinstance(network, ipaddress.IPv4Network) or network.is_multicast:
                    raise ValueError("allowed source CIDRs must be unicast IPv4 networks")
                networks.append(network)
            allowed_networks = tuple(networks)
        self._project_id = project_id
        self._parser = parser
        self._store = store
        self._id_factory = id_factory
        self._clock_ns = clock_ns
        self._allowed_source_networks = allowed_networks
        self._allowed_source_cidrs = (
            tuple(str(network) for network in allowed_networks)
            if allowed_networks is not None
            else None
        )
        self._last_source_timestamp: dict[tuple[str, str | None, str | None], datetime] = {}

    @property
    def project_id(self) -> str:
        return self._project_id

    @property
    def allowed_source_cidrs(self) -> tuple[str, ...] | None:
        return self._allowed_source_cidrs

    def ingest_datagram(
        self,
        raw: bytes,
        *,
        source_host: str,
        source_port: int,
        received_at_ns: int | None = None,
        truncated: bool = False,
    ) -> SyslogIngestResult:
        return self.ingest_message(
            raw,
            source_host=source_host,
            source_port=source_port,
            received_at_ns=received_at_ns,
            truncated=truncated,
            transport="udp",
            framing="datagram",
        )

    def ingest_message(
        self,
        raw: bytes,
        *,
        source_host: str,
        source_port: int,
        transport: str,
        framing: str,
        received_at_ns: int | None = None,
        truncated: bool = False,
        transport_context: dict[str, object] | None = None,
    ) -> SyslogIngestResult:
        self._require_allowed_source(source_host)
        event_id = self._id_factory()
        received = self._clock_ns() if received_at_ns is None else received_at_ns
        try:
            if transport not in {"udp", "tcp", "tls"}:
                raise ValueError("unsupported Syslog transport")
            if not isinstance(framing, str) or not framing:
                raise ValueError("Syslog framing is required")
            if transport_context is not None and not isinstance(transport_context, dict):
                raise TypeError("transport_context must be a dictionary or null")
            event = self._parser.parse(
                raw,
                event_id=event_id,
                received_at_ns=received,
                source_host=source_host,
                source_port=source_port,
                truncated=truncated,
            )
            event = self._classify_source_order(event)
            payload = event.to_payload()
            payload["transport"] = transport
            payload["framing"] = framing
            payload["transport_context"] = transport_context
            observation = BulkObservation(
                id=event_id,
                project_id=self._project_id,
                protocol="syslog",
                schema_version=1,
                received_at_ns=received,
                payload_json=canonical_json(payload),
            )
            self._store.append_observations((observation,))
        except (TypeError, ValueError) as cause:
            raise SyslogIngestError(
                "SYSLOG_INPUT_INVALID",
                "Syslog datagram envelope was rejected",
            ) from cause
        except RepositoryError as cause:
            raise SyslogIngestError(
                "SYSLOG_STORAGE_REJECTED",
                "Syslog observation could not be stored",
                cause_code=cause.code,
            ) from cause
        return SyslogIngestResult(event=event, observation=observation)

    def _require_allowed_source(self, source_host: str) -> None:
        networks = self._allowed_source_networks
        if networks is None:
            return
        try:
            address = ipaddress.ip_address(source_host)
        except ValueError as cause:
            raise SyslogIngestError(
                "SYSLOG_SOURCE_NOT_ALLOWED",
                "Syslog source address is outside the listener allowlist",
            ) from cause
        if not isinstance(address, ipaddress.IPv4Address) or not any(
            address in network for network in networks
        ):
            raise SyslogIngestError(
                "SYSLOG_SOURCE_NOT_ALLOWED",
                "Syslog source address is outside the listener allowlist",
            )

    def _classify_source_order(self, event: SyslogEvent) -> SyslogEvent:
        if event.source_timestamp is None:
            return event
        try:
            source_timestamp = datetime.fromisoformat(event.source_timestamp)
        except ValueError:
            return event
        key = (event.source_host, event.hostname, event.app_name)
        previous = self._last_source_timestamp.get(key)
        if previous is None or source_timestamp >= previous:
            self._last_source_timestamp[key] = source_timestamp
            return event
        issue = SyslogIssue(
            "SOURCE_TIMESTAMP_REORDERED",
            event.source_timestamp_offset or 0,
            event.source_timestamp_length,
        )
        return replace(
            event,
            issues=tuple(
                sorted(
                    (*event.issues, issue),
                    key=lambda item: (item.offset, item.code),
                )
            ),
        )
