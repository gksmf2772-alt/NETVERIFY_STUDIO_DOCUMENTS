import unittest
import xml.etree.ElementTree as ET
from datetime import UTC, datetime, timedelta

from netverify.storage import DeviceRecord, EndpointRecord
from netverify.workbench.netconf_service import (
    NetconfWorkbenchService,
    WorkbenchServiceError,
    _Target,
    _config_bytes,
    _snapshot_hash,
)


NETCONF = "urn:ietf:params:xml:ns:netconf:base:1.0"
NOKIA_CONF = "urn:nokia.com:sros:ns:yang:sr:conf"


class WorkbenchNetconfWriteInputTests(unittest.TestCase):
    def test_write_plan_binds_the_live_endpoint_identity(self) -> None:
        target = _Target(
            "project-1",
            DeviceRecord("device-1", "project-1", "SR12e", "172.100.101.172"),
            EndpointRecord(
                "endpoint-1",
                "device-1",
                "netconf",
                "management",
                "172.100.101.172",
                830,
                "ssh",
                "ipv4",
                15000,
            ),
        )
        response = (
            f'<rpc-reply xmlns="{NETCONF}" message-id="1"><data/></rpc-reply>'
        ).encode()

        request = NetconfWorkbenchService._write_request(
            object.__new__(NetconfWorkbenchService),
            target,
            config=f'<configure xmlns="{NOKIA_CONF}"><port/></configure>'.encode(),
            before_xml=response,
            capabilities=("urn:ietf:params:netconf:capability:candidate:1.0",),
            timeout=120,
            approval_binding_hash=None,
            approval_expires_at=datetime.now(UTC) + timedelta(minutes=10),
            lock_candidate=True,
        )

        self.assertEqual(request.target_device_id, "endpoint-1")

    def test_candidate_snapshot_hash_ignores_rpc_message_id(self) -> None:
        first = (
            f'<rpc-reply xmlns="{NETCONF}" message-id="preflight-1"><data>'
            f'<configure xmlns="{NOKIA_CONF}"><port/></configure>'
            "</data></rpc-reply>"
        ).encode()
        second = first.replace(b'preflight-1', b'write-before-2')
        changed = second.replace(b"<port/>", b"<router/>")

        self.assertEqual(_snapshot_hash(first), _snapshot_hash(second))
        self.assertNotEqual(_snapshot_hash(first), _snapshot_hash(changed))

    def test_nokia_model_payload_is_preserved(self) -> None:
        value = f'<configure xmlns="{NOKIA_CONF}"><router/></configure>'

        self.assertEqual(_config_bytes(value), value.encode())

    def test_full_md_cli_edit_config_rpc_is_unwrapped(self) -> None:
        value = (
            f'<rpc message-id="0" xmlns="{NETCONF}">'
            "<edit-config><target><candidate/></target><config>"
            f'<configure xmlns="{NOKIA_CONF}"><router><router-name>Base</router-name>'
            "<interface><interface-name>test</interface-name><ipv4><primary>"
            "<address>10.10.10.1</address><prefix-length>24</prefix-length>"
            "</primary></ipv4></interface></router></configure>"
            "</config></edit-config></rpc>"
        )

        normalized = _config_bytes(value)
        root = ET.fromstring(normalized)

        self.assertEqual(root.tag, f"{{{NOKIA_CONF}}}configure")
        self.assertNotIn(b"edit-config", normalized)
        self.assertNotIn(b"<config", normalized)
        self.assertIn(b"10.10.10.1", normalized)

    def test_config_wrapper_is_unwrapped(self) -> None:
        value = (
            f'<config xmlns="{NETCONF}">'
            f'<configure xmlns="{NOKIA_CONF}"><port/></configure>'
            "</config>"
        )

        normalized = _config_bytes(value)

        self.assertEqual(ET.fromstring(normalized).tag, f"{{{NOKIA_CONF}}}configure")

    def test_non_edit_rpc_and_non_candidate_target_are_rejected(self) -> None:
        with self.assertRaises(WorkbenchServiceError) as operation:
            _config_bytes(f'<rpc xmlns="{NETCONF}"><get/></rpc>')
        self.assertEqual(operation.exception.code, "NETCONF_WRITE_RPC_OPERATION_INVALID")

        with self.assertRaises(WorkbenchServiceError) as target:
            _config_bytes(
                f'<edit-config xmlns="{NETCONF}"><target><running/></target><config>'
                f'<configure xmlns="{NOKIA_CONF}"><port/></configure>'
                "</config></edit-config>"
            )
        self.assertEqual(target.exception.code, "NETCONF_WRITE_TARGET_INVALID")


if __name__ == "__main__":
    unittest.main()
