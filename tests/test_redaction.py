from __future__ import annotations

import pickle
import unittest
from dataclasses import dataclass

from netverify.security import (
    REDACTED,
    RedactionError,
    SecretValue,
    redact_for_logging,
    redact_for_serialization,
    redact_json_bytes,
)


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

    def test_dataclass_and_deterministic_json_share_the_redaction_path(self) -> None:
        @dataclass(frozen=True)
        class CredentialRecord:
            username: str
            password: SecretValue

        record = CredentialRecord("operator", SecretValue("canary-password"))

        self.assertEqual(
            redact_for_serialization(record),
            {"username": "operator", "password": REDACTED},
        )
        self.assertEqual(
            redact_json_bytes(record),
            b'{"password":"<redacted>","username":"operator"}',
        )
        self.assertEqual(
            redact_for_logging(record),
            '{"password":"<redacted>","username":"operator"}',
        )

    def test_sequence_and_set_variants_redact_to_json_compatible_values(self) -> None:
        value = (
            SecretValue("tuple-canary"),
            {SecretValue("set-canary")},
            frozenset({SecretValue("frozenset-canary")}),
        )

        self.assertEqual(
            redact_for_serialization(value),
            [REDACTED, [REDACTED], [REDACTED]],
        )

    def test_cycles_and_redacted_key_collisions_fail_closed(self) -> None:
        cyclic: list[object] = []
        cyclic.append(cyclic)
        with self.assertRaisesRegex(RedactionError, "cyclic"):
            redact_for_serialization(cyclic)

        with self.assertRaisesRegex(RedactionError, "keys must remain unique"):
            redact_for_serialization(
                {
                    SecretValue("first-canary"): "first",
                    SecretValue("second-canary"): "second",
                }
            )

    def test_non_json_value_fails_without_exposing_its_contents(self) -> None:
        class Unsupported:
            def __repr__(self) -> str:
                return "unsupported-canary"

        with self.assertRaises(RedactionError) as raised:
            redact_json_bytes({"unsupported": Unsupported()})
        self.assertNotIn("unsupported-canary", str(raised.exception))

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
