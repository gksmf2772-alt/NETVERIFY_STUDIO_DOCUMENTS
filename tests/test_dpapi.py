from __future__ import annotations

import os
import unittest

from netverify.security import (
    DpapiContextMismatch,
    generate_data_key,
    unwrap_data_key_current_user,
    wrap_data_key_current_user,
)


@unittest.skipUnless(os.name == "nt", "Windows DPAPI test")
class DpapiTests(unittest.TestCase):
    def test_current_user_wrap_round_trip(self) -> None:
        data_key = generate_data_key()
        context = b"project-001|vault-schema-1"
        wrapped = wrap_data_key_current_user(data_key, context=context)

        self.assertEqual(wrapped.scope, "CurrentUser")
        self.assertEqual(
            unwrap_data_key_current_user(wrapped, context=context),
            data_key,
        )
        self.assertNotIn(data_key.hex(), str(wrapped.to_dict()))

    def test_wrong_project_context_is_rejected_before_unprotect(self) -> None:
        wrapped = wrap_data_key_current_user(
            generate_data_key(),
            context=b"project-001",
        )
        with self.assertRaises(DpapiContextMismatch):
            unwrap_data_key_current_user(wrapped, context=b"project-002")


if __name__ == "__main__":
    unittest.main()
