from __future__ import annotations

import json
import logging
import pickle
import unittest
import zipfile
from dataclasses import dataclass
from io import BytesIO, StringIO

from netverify.security import (
    REDACTED,
    SecretValue,
    redact_for_logging,
    redact_json_bytes,
)

_CANARY = "typed-redaction-canary-credential"


@dataclass(frozen=True, slots=True)
class _ProtocolEvent:
    protocol: str
    username: str
    credential: SecretValue | str
    attributes: dict[str, object]


def _event(*, typed: bool = True) -> _ProtocolEvent:
    credential: SecretValue | str = SecretValue(_CANARY) if typed else _CANARY
    return _ProtocolEvent(
        protocol="NETCONF",
        username="operator",
        credential=credential,
        attributes={
            "community": SecretValue(_CANARY.encode("utf-8")),
            "nested": [SecretValue(_CANARY), {"safe": "visible"}],
        },
    )


def _log_bytes(event: _ProtocolEvent) -> bytes:
    stream = StringIO()
    handler = logging.StreamHandler(stream)
    logger = logging.getLogger("netverify.tests.typed-redaction")
    logger.handlers = [handler]
    logger.propagate = False
    logger.setLevel(logging.INFO)
    try:
        logger.info("event=%s credential=%s", redact_for_logging(event), event.credential)
        handler.flush()
        return stream.getvalue().encode("utf-8")
    finally:
        logger.handlers = []


def _export_bytes(event: _ProtocolEvent) -> bytes:
    output = BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("event.json", redact_json_bytes(event))
    return output.getvalue()


class TypedRedactionAcceptanceTests(unittest.TestCase):
    def test_typed_canary_is_absent_from_log_serialization_and_export(self) -> None:
        event = _event()
        serialized = redact_json_bytes(event)
        logged = _log_bytes(event)
        exported = _export_bytes(event)

        for surface in (serialized, logged, exported):
            with self.subTest(surface=surface[:20]):
                self.assertNotIn(_CANARY.encode("utf-8"), surface)
                self.assertIn(REDACTED.encode("utf-8"), surface)

        decoded = json.loads(serialized)
        self.assertEqual(decoded["credential"], REDACTED)
        self.assertEqual(decoded["attributes"]["community"], REDACTED)
        self.assertEqual(decoded["attributes"]["nested"][0], REDACTED)
        self.assertEqual(decoded["attributes"]["nested"][1], {"safe": "visible"})
        self.assertEqual(event.credential.reveal_bytes(), _CANARY.encode("utf-8"))

    def test_removing_typed_metadata_makes_the_canary_gate_fail(self) -> None:
        mutated = _event(typed=False)
        outputs = (
            redact_json_bytes(mutated),
            _log_bytes(mutated),
            _export_bytes(mutated),
        )

        self.assertTrue(
            all(_CANARY.encode("utf-8") in output for output in outputs),
            "the canary scanner must reject every surface when typed metadata is removed",
        )

    def test_direct_secret_formatting_and_pickle_paths_remain_non_exposing(self) -> None:
        secret = SecretValue(_CANARY)
        rendered = "|".join((str(secret), repr(secret), f"{secret}", f"{secret!r}"))

        self.assertNotIn(_CANARY, rendered)
        self.assertEqual(str(secret), REDACTED)
        with self.assertRaises(TypeError):
            pickle.dumps(secret)


if __name__ == "__main__":
    unittest.main()
