from __future__ import annotations

import hashlib
import http.client
import json
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from netverify.api import BootstrapTokenAuthority, LocalApiApplication, LocalApiServer
from netverify.engine import (
    CreateProject,
    RepositoryProjectDeviceService,
    RepositoryRunStateService,
)
from netverify.evidence import RuntimeClockIdentity
from netverify.nms import (
    InMemoryNmsAlarmStore,
    InMemoryNmsTimelineStore,
    NmsAlarmProfile,
    NmsAlarmRule,
    NmsAlarmSeverity,
    NmsAlarmSourceEvent,
    NmsAlarmSourceKind,
    NmsAlarmState,
    NmsKpiStatusView,
    NmsStatusState,
    NmsTimelineOrderBasis,
    NmsTimelineQuery,
    append_alarm_timeline_event,
    append_collector_health_timeline_event,
    append_run_action_timeline_event,
    append_status_timeline_event,
    timeline_clock_from_runtime_identity,
)
from netverify.storage import SqliteRepository


class NmsTimelineTest(unittest.TestCase):
    def test_epoch_scoped_order_uncertainty_drilldown_pagination_and_api(self) -> None:
        timeline_ids = iter(f"timeline-{index:02d}" for index in range(1, 20))
        timeline = InMemoryNmsTimelineStore(id_factory=lambda: next(timeline_ids))
        raw_sha = hashlib.sha256(b"source-event").hexdigest()

        with TemporaryDirectory() as directory:
            repository = SqliteRepository(Path(directory) / "nms-timeline.sqlite3")
            inventory = RepositoryProjectDeviceService(repository)
            runs = RepositoryRunStateService(repository)
            project = inventory.create_project(
                CreateProject("Timeline lab", "operator", "Asia/Seoul")
            )
            engine_a = _identity("host-a", "engine-a", "epoch-a")
            engine_b = _identity("host-b", "engine-b", "epoch-b")
            engine_c = _identity("host-c", "engine-c", "epoch-c")
            engine_d = _identity("host-d", "engine-d", "epoch-d")

            run_event = append_run_action_timeline_event(
                timeline,
                project_id=project.id,
                run_id="run-1",
                action="started",
                source_event_id="run-action-1",
                clock=_clock(engine_a, "host-a", monotonic_ns=100, utc_ns=1_000, source_ns=9_000),
            )
            duplicate = append_run_action_timeline_event(
                timeline,
                project_id=project.id,
                run_id="run-1",
                action="started",
                source_event_id="run-action-1",
                clock=_clock(engine_a, "host-a", monotonic_ns=100, utc_ns=1_000, source_ns=9_000),
            )
            self.assertEqual(duplicate.timeline_event_id, run_event.timeline_event_id)

            alarm_store = InMemoryNmsAlarmStore(
                NmsAlarmProfile(
                    "timeline-alarm-profile",
                    1,
                    100,
                    500,
                    (
                        NmsAlarmRule(
                            "link-down",
                            NmsAlarmSourceKind.SYSLOG,
                            "LINK_DOWN",
                            "interface.link",
                            NmsAlarmState.ACTIVE,
                            NmsAlarmSeverity.MAJOR,
                        ),
                    ),
                ),
                id_factory=lambda: "alarm-1",
            )
            alarm = alarm_store.ingest(
                NmsAlarmSourceEvent(
                    project.id,
                    "device-1",
                    NmsAlarmSourceKind.SYSLOG,
                    "syslog-1",
                    "raw-alarm-1",
                    "LINK_DOWN",
                    "eth0",
                    1_010,
                    100,
                    raw_sha,
                )
            )
            alarm_event = append_alarm_timeline_event(
                timeline,
                alarm,
                clock=_clock(
                    engine_a,
                    "host-a",
                    monotonic_ns=200,
                    utc_ns=1_010,
                    source_ns=100,
                ),
            )
            collector_event = append_collector_health_timeline_event(
                timeline,
                project_id=project.id,
                collector_id="syslog-collector-1",
                health="offline",
                source_event_id="collector-health-1",
                source_event_sha256=raw_sha,
                clock=_clock(
                    engine_b,
                    "host-b",
                    monotonic_ns=1,
                    utc_ns=1_005,
                    uncertainty_ns=20,
                ),
            )
            status_event = append_status_timeline_event(
                timeline,
                NmsKpiStatusView(
                    device_id="device-1",
                    kpi_id="reachability",
                    profile_sha256="a" * 64,
                    state=NmsStatusState.STALE,
                    stale_reason="collector_offline",
                    source_id="syslog-collector-1",
                    series_id="status-series-1",
                    normalized_value=None,
                    output_unit="boolean",
                    last_observed_at_ns=990,
                ),
                project_id=project.id,
                source_event_id="status-source-1",
                source_event_sha256=raw_sha,
                clock=_clock(
                    engine_c,
                    "host-c",
                    monotonic_ns=999_999,
                    utc_ns=1_005,
                    uncertainty_ns=20,
                ),
            )
            final_event = append_run_action_timeline_event(
                timeline,
                project_id=project.id,
                run_id="run-1",
                action="completed",
                source_event_id="run-action-2",
                clock=_clock(
                    engine_d,
                    "host-d",
                    monotonic_ns=0,
                    utc_ns=2_000,
                    uncertainty_ns=1,
                ),
            )

            page = timeline.list_project_timeline(project.id, NmsTimelineQuery())
            ordered_ids = [item.event.timeline_event_id for item in page.items]
            self.assertLess(
                ordered_ids.index(run_event.timeline_event_id),
                ordered_ids.index(alarm_event.timeline_event_id),
            )
            self.assertEqual(
                [collector_event.timeline_event_id, status_event.timeline_event_id],
                [
                    event_id
                    for event_id in ordered_ids
                    if event_id
                    in {collector_event.timeline_event_id, status_event.timeline_event_id}
                ],
            )
            alarm_item = next(
                item
                for item in page.items
                if item.event.timeline_event_id == alarm_event.timeline_event_id
            )
            self.assertEqual(alarm_item.scope_sequence, 2)
            self.assertEqual(alarm_event.clock.source_wall_time_ns, 100)
            collector_item = next(
                item
                for item in page.items
                if item.event.timeline_event_id == collector_event.timeline_event_id
            )
            self.assertEqual(
                collector_item.order_from_previous, NmsTimelineOrderBasis.UTC_UNCERTAIN
            )
            self.assertTrue(collector_item.order_uncertain)
            final_item = next(
                item
                for item in page.items
                if item.event.timeline_event_id == final_event.timeline_event_id
            )
            self.assertEqual(final_item.order_from_previous, NmsTimelineOrderBasis.UTC_CERTAIN)
            self.assertFalse(final_item.order_uncertain)
            self.assertTrue(
                all(
                    any(link.kind.value in {"raw_event", "run"} for link in item.event.links)
                    for item in page.items
                )
            )

            now_ns = 3_000
            auth = BootstrapTokenAuthority(
                clock_ns=lambda: now_ns,
                token_factory=lambda: "nms-timeline-token-000000000000001",
            )
            credential = auth.issue(process_id=os.getpid(), ttl_seconds=60)
            server = LocalApiServer(
                LocalApiApplication(
                    auth=auth,
                    inventory=inventory,
                    runs=runs,
                    nms_timeline=timeline,
                    cursor_secret=b"nms-timeline-cursor-secret-32bytes",
                    clock_ns=lambda: now_ns,
                )
            ).start()
            try:
                first_status, first_body = _request(
                    server,
                    credential.token,
                    credential.process_id,
                    f"/v1/projects/{project.id}/timeline?limit=3",
                )
                self.assertEqual(first_status, 200)
                self.assertEqual(first_body["total_matched_events"], 5)
                self.assertEqual(len(first_body["items"]), 3)
                self.assertIsNotNone(first_body["next_cursor"])
                second_status, second_body = _request(
                    server,
                    credential.token,
                    credential.process_id,
                    f"/v1/projects/{project.id}/timeline?limit=3&cursor={first_body['next_cursor']}",
                )
                self.assertEqual(second_status, 200)
                self.assertEqual(len(second_body["items"]), 2)
                self.assertIsNone(second_body["next_cursor"])
                combined = first_body["items"] + second_body["items"]
                self.assertEqual(combined[-1]["order_from_previous"], "receive_utc_certain")
                self.assertTrue(any(item["order_uncertain"] for item in combined))
                self.assertTrue(all(item["links"] for item in combined))
                serialized = json.dumps(combined, sort_keys=True)
                self.assertNotIn("assign", serialized.lower())
                self.assertNotIn("topology", serialized.lower())

                append_collector_health_timeline_event(
                    timeline,
                    project_id=project.id,
                    collector_id="snmp-collector-1",
                    health="online",
                    source_event_id="collector-health-2",
                    source_event_sha256=raw_sha,
                    clock=_clock(engine_d, "host-d", monotonic_ns=10, utc_ns=2_100),
                )
                changed_status, changed_body = _request(
                    server,
                    credential.token,
                    credential.process_id,
                    f"/v1/projects/{project.id}/timeline?limit=3&cursor={first_body['next_cursor']}",
                )
                self.assertEqual(changed_status, 409)
                self.assertEqual(
                    changed_body["error"]["code"],
                    "NMS_TIMELINE_SNAPSHOT_CHANGED",
                )
            finally:
                server.close()
                repository.close()


def _identity(host_id: str, engine_id: str, epoch_id: str) -> RuntimeClockIdentity:
    return RuntimeClockIdentity(
        engine_instance_id=engine_id,
        boot_id=f"boot-{host_id}",
        worker_generation=1,
        wall_clock_source="windows.precise-system-time",
        wall_clock_offset_ns=0,
        monotonic_source="windows.query-performance-counter",
        monotonic_epoch_id=epoch_id,
    )


def _clock(
    identity: RuntimeClockIdentity,
    host_id: str,
    *,
    monotonic_ns: int,
    utc_ns: int,
    uncertainty_ns: int = 2,
    source_ns: int | None = None,
):
    return timeline_clock_from_runtime_identity(
        identity,
        host_id=host_id,
        receive_monotonic_ns=monotonic_ns,
        received_at_utc_ns=utc_ns,
        clock_uncertainty_ns=uncertainty_ns,
        source_wall_time_ns=source_ns,
    )


def _request(
    server: LocalApiServer,
    token: str,
    process_id: int,
    target: str,
) -> tuple[int, dict[str, object]]:
    host, port = server.address
    connection = http.client.HTTPConnection(host, port, timeout=5)
    try:
        connection.request(
            "GET",
            target,
            headers={
                "Authorization": f"Bearer {token}",
                "X-NetVerify-Process-ID": str(process_id),
            },
        )
        response = connection.getresponse()
        return response.status, json.loads(response.read())
    finally:
        connection.close()


if __name__ == "__main__":
    unittest.main()
