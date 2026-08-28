from __future__ import annotations

import unittest

from netverify.ui.workbench_window import _SNMP_READ_EXAMPLES, _snmp_oid_label


class SnmpWorkbenchUiTests(unittest.TestCase):
    def test_examples_cover_scalar_get_and_table_walk(self) -> None:
        self.assertEqual(_SNMP_READ_EXAMPLES["system-summary"][0], "GET")
        self.assertEqual(_SNMP_READ_EXAMPLES["interface-oper-status"][0], "WALK")
        self.assertEqual(
            _SNMP_READ_EXAMPLES["interface-oper-status"][1],
            "1.3.6.1.2.1.2.2.1.8",
        )

    def test_standard_oid_labels_include_table_index(self) -> None:
        self.assertEqual(_snmp_oid_label("1.3.6.1.2.1.1.1.0"), "sysDescr")
        self.assertEqual(
            _snmp_oid_label("1.3.6.1.2.1.31.1.1.1.1.7"),
            "ifName[7]",
        )
        self.assertEqual(_snmp_oid_label("1.3.6.1.4.1.99999.1.0"), "미해석 OID")


if __name__ == "__main__":
    unittest.main()
