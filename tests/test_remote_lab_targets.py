from __future__ import annotations

import unittest

from netverify.workbench.file_transfer_service import _file_transfer_target
from netverify.workbench.netconf_service import WorkbenchServiceError
from netverify.workbench.ntp_service import _ntp_target_ip
from netverify.workbench.snmp_service import _exact_target_cidr


class RemoteLabTargetTests(unittest.TestCase):
    def test_real_lab_ipv4_targets_are_accepted(self) -> None:
        self.assertEqual(_file_transfer_target("172.100.101.172"), "172.100.101.172")
        self.assertEqual(_ntp_target_ip("172.100.101.172"), "172.100.101.172")
        self.assertEqual(_exact_target_cidr("172.100.101.172"), "172.100.101.172/32")

    def test_unspecified_and_multicast_targets_remain_rejected(self) -> None:
        for host in ("0.0.0.0", "239.1.1.1", "255.255.255.255"):
            with self.subTest(host=host), self.assertRaises(WorkbenchServiceError):
                _file_transfer_target(host)
            with self.subTest(host=host), self.assertRaises(WorkbenchServiceError):
                _ntp_target_ip(host)


if __name__ == "__main__":
    unittest.main()
