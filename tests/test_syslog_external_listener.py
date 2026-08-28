from __future__ import annotations

import socket
import tempfile
import time
import unittest
from pathlib import Path

from netverify.workbench import WorkbenchRuntime, WorkbenchRuntimeConfig


class SyslogExternalListenerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.runtime = WorkbenchRuntime(
            WorkbenchRuntimeConfig(
                Path(self.temporary_directory.name),
                Path("docs/requirements/build-capability-manifest.json").resolve(),
            )
        )
        self.client = self.runtime.client()
        self.project = self.client.request(
            "POST",
            "/v1/projects",
            payload={"name": "External Syslog", "owner": "local", "timezone": "Asia/Seoul"},
            mutation=True,
        ).body["project"]

    def tearDown(self) -> None:
        self.runtime.close()
        self.temporary_directory.cleanup()

    def test_external_udp_bind_accepts_only_approved_source(self) -> None:
        listener = self._start_listener(("127.0.0.1/32",))
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                sender.sendto(
                    b"<13>1 - router test 7 event - external source accepted",
                    ("127.0.0.1", listener["port"]),
                )
            event = self._wait_for_event()
            self.assertEqual(event["source_host"], "127.0.0.1")
            self.assertEqual(event["message"], "external source accepted")
            listed = self._listener(listener["listener_id"])
            self.assertEqual(listed["host"], "0.0.0.0")
            self.assertEqual(listed["allowed_source_cidrs"], ["127.0.0.1/32"])
            self.assertTrue(listed["external_bind"])
        finally:
            self._stop_listener(listener["listener_id"])

    def test_disallowed_udp_source_is_counted_and_not_stored(self) -> None:
        listener = self._start_listener(("192.0.2.0/24",))
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                sender.sendto(
                    b"<13>1 - router test 7 event - should be rejected",
                    ("127.0.0.1", listener["port"]),
                )
            deadline = time.monotonic() + 2
            listed = self._listener(listener["listener_id"])
            while (
                listed["stats"]["source_policy_rejections"] < 1
                and time.monotonic() < deadline
            ):
                time.sleep(0.02)
                listed = self._listener(listener["listener_id"])
            self.assertEqual(listed["stats"]["source_policy_rejections"], 1)
            events = self.client.request(
                "GET", f"/v1/syslog/events?project_id={self.project['id']}&limit=100"
            ).body["items"]
            self.assertEqual(events, [])
        finally:
            self._stop_listener(listener["listener_id"])

    def test_external_and_wildcard_bind_require_separate_approvals(self) -> None:
        response = self.client.request(
            "POST",
            "/v1/syslog/listeners/start",
            payload={
                "project_id": self.project["id"],
                "transport": "udp",
                "bind_host": "0.0.0.0",
                "port": 0,
                "framing": "octet-counting",
                "allowed_source_cidrs": ["127.0.0.1/32"],
            },
            mutation=True,
        )
        self.assertEqual(response.status, 400)
        self.assertEqual(response.body["error"]["code"], "SYSLOG_EXTERNAL_BIND_OPT_IN_REQUIRED")

        response = self.client.request(
            "POST",
            "/v1/syslog/listeners/start",
            payload={
                "project_id": self.project["id"],
                "transport": "udp",
                "bind_host": "0.0.0.0",
                "port": 0,
                "framing": "octet-counting",
                "allowed_source_cidrs": ["127.0.0.1/32"],
                "external_bind_opt_in": True,
            },
            mutation=True,
        )
        self.assertEqual(response.status, 400)
        self.assertEqual(response.body["error"]["code"], "SYSLOG_WILDCARD_OPT_IN_REQUIRED")

    def _start_listener(self, sources: tuple[str, ...]) -> dict[str, object]:
        response = self.client.request(
            "POST",
            "/v1/syslog/listeners/start",
            payload={
                "project_id": self.project["id"],
                "transport": "udp",
                "bind_host": "0.0.0.0",
                "port": 0,
                "framing": "octet-counting",
                "allowed_source_cidrs": list(sources),
                "external_bind_opt_in": True,
                "wildcard_opt_in": True,
            },
            mutation=True,
        )
        self.assertEqual(response.status, 201, response.body)
        return response.body["listener"]

    def _listener(self, listener_id: str) -> dict[str, object]:
        items = self.client.request(
            "GET", f"/v1/syslog/listeners?project_id={self.project['id']}"
        ).body["items"]
        return next(item for item in items if item["listener_id"] == listener_id)

    def _wait_for_event(self) -> dict[str, object]:
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            items = self.client.request(
                "GET", f"/v1/syslog/events?project_id={self.project['id']}&limit=100"
            ).body["items"]
            if items:
                return items[0]
            time.sleep(0.02)
        self.fail("External Syslog event was not stored before the deadline")

    def _stop_listener(self, listener_id: str) -> None:
        response = self.client.request(
            "POST",
            f"/v1/syslog/listeners/{listener_id}/stop",
            payload={},
            mutation=True,
        )
        self.assertEqual(response.status, 200, response.body)


if __name__ == "__main__":
    unittest.main()
