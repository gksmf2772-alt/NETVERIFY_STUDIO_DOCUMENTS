from __future__ import annotations

import os
import unittest

from netverify.security import (
    DpapiContextMismatch,
    WrappedSecret,
    current_user_sid,
    generate_data_key,
    protect_secret_current_user,
    unprotect_secret_current_user,
    unwrap_data_key_current_user,
    wrap_data_key_current_user,
)


@unittest.skipUnless(os.name == "nt", "Windows DPAPI test")
class DpapiTests(unittest.TestCase):
    def test_effective_user_sid_and_generic_secret_round_trip(self) -> None:
        sid = current_user_sid()
        context = b"interactive-vault|credential-001|version-1"
        wrapped = protect_secret_current_user(
            b"credential-canary",
            context=context,
        )

        self.assertTrue(sid.startswith("S-1-"))
        self.assertIsInstance(wrapped, WrappedSecret)
        self.assertEqual(
            unprotect_secret_current_user(wrapped, context=context), b"credential-canary"
        )
        self.assertNotIn("credential-canary", str(wrapped.to_dict()))

    def test_generic_secret_context_mutation_is_rejected(self) -> None:
        wrapped = protect_secret_current_user(b"credential-canary", context=b"context-a")

        with self.assertRaises(DpapiContextMismatch):
            unprotect_secret_current_user(wrapped, context=b"context-b")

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
