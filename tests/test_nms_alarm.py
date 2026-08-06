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
from netverify.netconf import (
    NetconfNotificationKind,
    NetconfNotificationRecord,
)
from netverify.nms import (
    InMemoryNmsAlarmStore,
    NmsAlarmProfile,
    NmsAlarmRule,
    NmsAlarmSeverity,
    NmsAlarmSourceKind,
    NmsAlarmState,
    alarm_event_from_netconf,
    alarm_event_from_snmp,
    alarm_event_from_syslog,
)
from netverify.snmp import SnmpNotificationReceipt
from netverify.storage import BulkObservation, SqliteRepository
from netverify.syslog import SyslogParser, SyslogParserProfile


class NmsAlarmTest(unittest.TestCase):
    def test_mixed_source_dedup_raw_links_state_versions_stale_and_api(self) -> None:
        profile = NmsAlarmProfile(
            profile_id="local-alarm-normalization",
            profile_version=1,
            dedup_window_ns=100,
            stale_after_ns=500,
            rules=(
                NmsAlarmRule(
                    "syslog-link-down",
                    NmsAlarmSourceKind.SYSLOG,
                    "LINK_DOWN",
                    "interface.link",
                    NmsAlarmState.ACTIVE,
                    NmsAlarmSeverity.MAJOR,
                ),
                NmsAlarmRule(
                    "syslog-link-up",
                    NmsAlarmSourceKind.SYSLOG,
                    "LINK_UP",
                    "interface.link",
                    NmsAlarmState.CLEARED,
                    NmsAlarmSeverity.INFO,
                ),
                NmsAlarmRule(
                    "snmp-link-down",
                    NmsAlarmSourceKind.SNMP_TRAP,
                    "1.3.6.1.6.3.1.1.5.3",
                    "interface.link",
                    NmsAlarmState.ACTIVE,
                    NmsAlarmSeverity.CRITICAL,
                ),
                NmsAlarmRule(
                    "netconf-link-down",
                    NmsAlarmSourceKind.NETCONF_NOTIFICATION,
                    "{urn:ietf:params:xml:ns:yang:ietf-interfaces}linkDown",
                    "interface.link",
                    NmsAlarmState.ACTIVE,
                    NmsAlarmSeverity.WARNING,
                ),
            ),
        )
        ids = iter(f"alarm-{index:02d}" for index in range(1, 20))
        alarms = InMemoryNmsAlarmStore(profile, id_factory=lambda: next(ids))
        parser = SyslogParser(SyslogParserProfile("UTC", 0))

        first = self._syslog(parser, "syslog-1", "LINK_DOWN", 100)
        second = self._syslog(parser, "syslog-2", "LINK_DOWN", 150)
        clear = self._syslog(parser, "syslog-3", "LINK_UP", 180)
        first_alarm = alarms.ingest(
            alarm_event_from_syslog(
                first,
                project_id="project-1",
                device_id="device-1",
                source_instance_id="syslog-listener-1",
            )
        )
        second_alarm = alarms.ingest(
            alarm_event_from_syslog(
                second,
                project_id="project-1",
                device_id="device-1",
                source_instance_id="syslog-listener-1",
            )
        )
        replay = alarms.ingest(
            alarm_event_from_syslog(
                second,
                project_id="project-1",
                device_id="device-1",
                source_instance_id="syslog-listener-1",
            )
        )
        cleared = alarms.ingest(
            alarm_event_from_syslog(
                clear,
                project_id="project-1",
                device_id="device-1",
                source_instance_id="syslog-listener-1",
            )
        )
        self.assertEqual(first_alarm.alarm_id, second_alarm.alarm_id)
        self.assertEqual(replay.count, 2)
        self.assertEqual(cleared.count, 3)
        self.assertEqual(cleared.state, NmsAlarmState.CLEARED)
        self.assertEqual(cleared.state_version, 3)
        self.assertEqual(len(cleared.raw_links), 3)
        self.assertEqual(
            [link.source_event_id for link in cleared.raw_links],
            ["syslog-1", "syslog-2", "syslog-3"],
        )

        different_device = alarms.ingest(
            alarm_event_from_syslog(
                self._syslog(parser, "syslog-4", "LINK_DOWN", 190),
                project_id="project-1",
                device_id="device-2",
                source_instance_id="syslog-listener-1",
            )
        )
        trap = alarms.ingest(
            alarm_event_from_snmp(
                self._snmp_receipt(200),
                device_id="device-1",
                source_instance_id="trap-listener-1",
                object_key="eth0",
            )
        )
        netconf = alarms.ingest(
            alarm_event_from_netconf(
                NetconfNotificationRecord(
                    kind=NetconfNotificationKind.EVENT,
                    event_time="2026-08-04T00:00:00Z",
                    content_qnames=("{urn:ietf:params:xml:ns:yang:ietf-interfaces}linkDown",),
                    payload_sha256=hashlib.sha256(b"<notification/>").hexdigest(),
                    raw_xml=b"<notification/>",
                ),
                project_id="project-1",
                device_id="device-1",
                source_instance_id="netconf-session-1",
                source_event_id="netconf-1",
                received_at_ns=210,
                object_key="eth0",
            )
        )
        outside_window = alarms.ingest(
            alarm_event_from_syslog(
                self._syslog(parser, "syslog-5", "LINK_DOWN", 1_000),
                project_id="project-1",
                device_id="device-1",
                source_instance_id="syslog-listener-1",
            )
        )
        self.assertEqual(
            len(
                {
                    cleared.alarm_id,
                    different_device.alarm_id,
                    trap.alarm_id,
                    netconf.alarm_id,
                    outside_window.alarm_id,
                }
            ),
            5,
        )

        changed = alarms.sweep_stale(now_ns=2_000)
        self.assertEqual(len(changed), 4)
        self.assertTrue(all(item.state is NmsAlarmState.ACTIVE for item in changed))
        self.assertTrue(all(item.stale for item in changed))
        self.assertTrue(
            all(item.transitions[-1].state_version == item.state_version for item in changed)
        )
        self.assertEqual(cleared.state_version, 3)

        with TemporaryDirectory() as directory:
            repository = SqliteRepository(Path(directory) / "nms-alarm.sqlite3")
            inventory = RepositoryProjectDeviceService(repository)
            runs = RepositoryRunStateService(repository)
            project = inventory.create_project(
                CreateProject("Alarm lab", "operator", "Asia/Seoul"),
            )
            # The query store is deliberately project-scoped; ingest one record
            # under the API project.
            api_event = alarm_event_from_syslog(
                self._syslog(parser, "api-syslog-1", "LINK_DOWN", 2_100),
                project_id=project.id,
                device_id="api-device-1",
                source_instance_id="syslog-listener-1",
            )
            alarms.ingest(api_event)
            alarms.sweep_stale(now_ns=3_000)
            now_ns = 3_100
            auth = BootstrapTokenAuthority(
                clock_ns=lambda: now_ns,
                token_factory=lambda: "nms-alarm-token-00000000000000001",
            )
            credential = auth.issue(process_id=os.getpid(), ttl_seconds=60)
            server = LocalApiServer(
                LocalApiApplication(
                    auth=auth,
                    inventory=inventory,
                    runs=runs,
                    nms_alarms=alarms,
                    cursor_secret=b"nms-alarm-cursor-secret-32bytes!!",
                    clock_ns=lambda: now_ns,
                )
            ).start()
            try:
                status, body = _request(
                    server,
                    credential.token,
                    credential.process_id,
                    f"/v1/projects/{project.id}/alarms?stale=true&source_kind=syslog",
                )
                self.assertEqual(status, 200)
                self.assertEqual(body["total_matched_alarms"], 1)
                alarm = body["items"][0]
                self.assertEqual(alarm["state"], "active")
                self.assertTrue(alarm["stale"])
                self.assertEqual(alarm["raw_links"][0]["source_event_id"], "api-syslog-1")
                self.assertEqual(alarm["transitions"][-1]["state_version"], 2)
                serialized = json.dumps(body, sort_keys=True)
                self.assertNotIn("assign", serialized.lower())
                self.assertNotIn("raw_base64", serialized)
                self.assertNotIn("interface down", serialized)
            finally:
                server.close()
                repository.close()

    @staticmethod
    def _syslog(
        parser: SyslogParser,
        event_id: str,
        msgid: str,
        received_at_ns: int,
    ):
        raw = (f"<131>1 2026-08-04T00:00:00Z router-01 linkd 10 {msgid} - interface down").encode()
        return parser.parse(
            raw,
            event_id=event_id,
            received_at_ns=received_at_ns,
            source_host="192.0.2.10",
            source_port=514,
        )

    @staticmethod
    def _snmp_receipt(received_at_ns: int) -> SnmpNotificationReceipt:
        raw_hash = hashlib.sha256(b"snmp-trap").hexdigest()
        payload = {
            "varbinds": [
                {
                    "oid": "1.3.6.1.6.3.1.1.4.1.0",
                    "value": {
                        "type": "OBJECT_IDENTIFIER",
                        "value": "1.3.6.1.6.3.1.1.5.3",
                    },
                }
            ]
        }
        observation = BulkObservation(
            id="snmp-observation-1",
            project_id="project-1",
            protocol="snmp",
            schema_version=1,
            received_at_ns=received_at_ns,
            payload_json=json.dumps(payload),
        )
        return SnmpNotificationReceipt(
            version="v2c",
            kind="trap",
            request_id=1,
            source_host="192.0.2.10",
            source_port=162,
            duplicate=False,
            acknowledgement_applicable=False,
            response_sent=False,
            processing_delay_ns=None,
            error_code=None,
            raw_pdu_sha256=raw_hash,
            observation=observation,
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
