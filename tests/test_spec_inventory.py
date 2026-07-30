from __future__ import annotations

import unittest

from tools.check_spec_counts import scan_spec, validate_spec


class SpecInventoryTests(unittest.TestCase):
    def test_normative_inventory_matches_v05_baseline(self) -> None:
        _, errors = validate_spec()
        self.assertEqual(errors, [])

    def test_promoted_netconf_and_security_requirements_are_v1_must(self) -> None:
        inventory = scan_spec()
        self.assertEqual(inventory.requirement_priorities["MUST"], 222)
        self.assertEqual(inventory.requirement_targets["V1.0"], 160)
        self.assertEqual(inventory.capability_priorities["MUST"], 75)
        self.assertEqual(inventory.capability_targets["V1.0"], 51)


if __name__ == "__main__":
    unittest.main()
