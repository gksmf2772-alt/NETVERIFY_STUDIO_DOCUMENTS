"""Frozen-process smoke helpers for the Windows portable bundle."""

from __future__ import annotations

import asyncio
import os
import socket
from collections.abc import Iterable

from netverify.storage import BulkObservation
from netverify.syslog import (
    SyslogIngestService,
    SyslogParser,
    SyslogParserProfile,
    SyslogUdpCollector,
)

from .portable import capture_runtime_probe, runtime_probe_payload, validate_runtime_probe


class _MemoryObservationStore:
    def __init__(self) -> None:
        self.observations: list[BulkObservation] = []

    def append_observations(self, observations: Iterable[BulkObservation]) -> None:
        self.observations.extend(observations)

    def list_observations(
        self,
        project_id: str,
        *,
        protocol: str | None = None,
        after_id: str | None = None,
        limit: int = 200,
    ) -> tuple[BulkObservation, ...]:
        del after_id
        return tuple(
            item
            for item in self.observations
            if item.project_id == project_id and (protocol is None or item.protocol == protocol)
        )[:limit]

    def delete_observations(self, project_id: str, *, protocol: str) -> int:
        before = len(self.observations)
        self.observations = [
            item
            for item in self.observations
            if not (item.project_id == project_id and item.protocol == protocol)
        ]
        return before - len(self.observations)


def cli_smoke_payload() -> dict[str, object]:
    probe = capture_runtime_probe()
    support = validate_runtime_probe(probe)
    loopback_ok = asyncio.run(_loopback_syslog_smoke())
    return {
        "event": "runtime_smoke",
        "loopback_syslog_ok": loopback_ok,
        "pid": os.getpid(),
        "role": "cli",
        "runtime_probe": runtime_probe_payload(probe),
        "runtime_support": support,
        "schema_version": "netverify-runtime-smoke/v1",
    }


async def _loopback_syslog_smoke() -> bool:
    store = _MemoryObservationStore()
    parser = SyslogParser(SyslogParserProfile("UTC", 0))
    service = SyslogIngestService("portable-smoke", parser, store)
    collector = await SyslogUdpCollector.start(service)
    sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sender.sendto(b"<13>Oct 11 22:14:15 localhost nvs: portable-smoke", collector.local_address)
        result = await collector.receive(timeout_seconds=2.0)
        return (
            result.event.format == "RFC3164"
            and result.event.message == "portable-smoke"
            and len(store.observations) == 1
            and collector.stats.observations_stored == 1
        )
    finally:
        sender.close()
        await collector.close()
