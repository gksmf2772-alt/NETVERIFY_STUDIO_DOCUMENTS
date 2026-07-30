from __future__ import annotations

import pickle
import unittest

from netverify.security import REDACTED, SecretValue, redact_for_serialization


class SecretRedactionTests(unittest.TestCase):
    def test_string_and_repr_never_expose_the_secret(self) -> None:
        secret = SecretValue("canary-password")
        self.assertEqual(str(secret), REDACTED)
        self.assertEqual(repr(secret), "SecretValue(<redacted>)")
        self.assertNotIn("canary-password", repr(secret))

    def test_nested_serialization_uses_typed_redaction(self) -> None:
        payload = {
            "credential": SecretValue("canary-password"),
            "nested": [SecretValue(b"community"), {"safe": "value"}],
        }
        redacted = redact_for_serialization(payload)
        self.assertEqual(redacted["credential"], REDACTED)
        self.assertEqual(redacted["nested"][0], REDACTED)
        self.assertEqual(redacted["nested"][1]["safe"], "value")

    def test_pickling_is_blocked(self) -> None:
        with self.assertRaises(TypeError):
            pickle.dumps(SecretValue("canary"))

    def test_clear_overwrites_the_owned_buffer(self) -> None:
        secret = SecretValue("canary")
        self.assertEqual(secret.reveal_bytes(), b"canary")
        secret.clear()
        self.assertEqual(secret.reveal_bytes(), b"\x00" * len("canary"))


if __name__ == "__main__":
    unittest.main()
