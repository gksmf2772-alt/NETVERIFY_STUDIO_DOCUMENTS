from __future__ import annotations

import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from tools.netconf_fixtures import (
    DEFAULT_FIXTURE_DIR,
    FIXTURE_SCHEMA,
    decode_chunked_stream,
    load_manifest,
    validate_fixture_corpus,
    write_fixture_corpus,
)


class NetconfGoldenFixtureTests(unittest.TestCase):
    def test_fixture_manifest_schema_is_strict_json(self) -> None:
        schema = json.loads(FIXTURE_SCHEMA.read_text(encoding="utf-8"))

        self.assertEqual(schema["$schema"], "https://json-schema.org/draft/2020-12/schema")

    def test_committed_corpus_covers_every_o02_role(self) -> None:
        manifest = load_manifest()

        validation = validate_fixture_corpus(manifest)

        self.assertEqual(validation.errors, ())
        self.assertEqual(len(manifest["fixtures"]), 12)
        self.assertEqual(len(validation.covered_roles), 10)

    def test_generation_is_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            fixture_dir = Path(directory)

            generated = write_fixture_corpus(fixture_dir)
            validation = validate_fixture_corpus(generated, fixture_dir=fixture_dir)

        self.assertEqual(generated, load_manifest())
        self.assertEqual(validation.errors, ())

    def test_base11_hellos_still_use_base10_delimiter(self) -> None:
        for name in ("client-hello-base11.wire", "server-hello-base11.wire"):
            content = (DEFAULT_FIXTURE_DIR / name).read_bytes()

            self.assertIn(b"urn:ietf:params:netconf:base:1.1", content)
            self.assertTrue(content.endswith(b"]]>]]>"))
            self.assertFalse(content.startswith(b"\n#"))

    def test_chunk_decoder_handles_a_pipelined_write_stream(self) -> None:
        content = (DEFAULT_FIXTURE_DIR / "candidate-confirm-success.wire").read_bytes()

        messages = decode_chunked_stream(content)

        self.assertEqual(len(messages), 6)
        self.assertIn(b'message-id="201"', messages[0])
        self.assertIn(b"<unlock>", messages[-1])

    def test_invalid_chunk_length_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "chunk length exceeds available bytes"):
            decode_chunked_stream(b"\n#99\n<rpc/>")

    def test_fixture_byte_tampering_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            fixture_dir = Path(directory)
            manifest = write_fixture_corpus(fixture_dir)
            target = fixture_dir / "get-request-chunked.wire"
            target.write_bytes(target.read_bytes() + b"x")

            validation = validate_fixture_corpus(manifest, fixture_dir=fixture_dir)

        self.assertTrue(any("byte count does not match" in error for error in validation.errors))
        self.assertTrue(any("SHA-256 does not match" in error for error in validation.errors))

    def test_missing_required_role_is_rejected(self) -> None:
        manifest = copy.deepcopy(load_manifest())
        fault_profile = next(
            fixture
            for fixture in manifest["fixtures"]
            if fixture["id"] == "NETCONF-FIXTURE-MOCK-FAULTS"
        )
        fault_profile["roles"] = []

        validation = validate_fixture_corpus(manifest)

        self.assertTrue(
            any(
                "required O-02 fixture roles are uncovered" in error
                and "netconf-delay-and-drop" in error
                for error in validation.errors
            )
        )

    def test_dtd_and_entity_declarations_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            fixture_dir = Path(directory)
            manifest = write_fixture_corpus(fixture_dir)
            target = fixture_dir / "client-hello-base11.wire"
            content = target.read_bytes().replace(
                b"<hello",
                b'<!DOCTYPE hello [<!ENTITY probe "forbidden">]>\n<hello',
                1,
            )
            target.write_bytes(content)
            fixture = next(
                item
                for item in manifest["fixtures"]
                if item["id"] == "NETCONF-FIXTURE-CLIENT-HELLO-BASE11"
            )
            fixture["bytes"] = len(content)
            fixture["sha256"] = hashlib.sha256(content).hexdigest()

            validation = validate_fixture_corpus(manifest, fixture_dir=fixture_dir)

        self.assertTrue(
            any("DTD and entity declarations are forbidden" in error for error in validation.errors)
        )


if __name__ == "__main__":
    unittest.main()
