from __future__ import annotations

import base64
import unittest
from dataclasses import replace

from netverify.security import (
    ArtifactAad,
    ArtifactClassification,
    ArtifactIntegrityError,
    NonceReservation,
    decrypt_secret_artifact,
    encrypt_secret_artifact,
    generate_data_key,
    validate_secret_artifact_envelope,
)

_PROVENANCE_HASH = "a" * 64


def _aad(*, artifact_id: str = "artifact-001") -> ArtifactAad:
    return ArtifactAad(
        project_id="project-001",
        artifact_id=artifact_id,
        schema_version="1.0",
        classification=ArtifactClassification.SECRET_BEARING,
        provenance_hash=_PROVENANCE_HASH,
        key_reference="vault://project-001/key-001",
    )


def _reservation() -> NonceReservation:
    return NonceReservation(
        reservation_id="reservation-001",
        nonce=b"\x01" * 12,
        durable=True,
    )


class ArtifactCryptoTests(unittest.TestCase):
    def test_secret_artifact_round_trip(self) -> None:
        plaintext = b"canary-secret-pdu"
        data_key = generate_data_key()
        envelope = encrypt_secret_artifact(
            plaintext,
            data_key=data_key,
            aad=_aad(),
            nonce_reservation=_reservation(),
        )

        self.assertEqual(
            decrypt_secret_artifact(envelope, data_key=data_key, aad=_aad()),
            plaintext,
        )
        self.assertNotIn(plaintext, envelope.to_json_bytes())
        self.assertEqual(envelope.algorithm, "AES-256-GCM")

    def test_context_is_authenticated(self) -> None:
        data_key = generate_data_key()
        envelope = encrypt_secret_artifact(
            b"secret",
            data_key=data_key,
            aad=_aad(),
            nonce_reservation=_reservation(),
        )
        with self.assertRaises(ArtifactIntegrityError):
            decrypt_secret_artifact(
                envelope,
                data_key=data_key,
                aad=_aad(artifact_id="artifact-002"),
            )

    def test_ciphertext_tampering_is_rejected(self) -> None:
        data_key = generate_data_key()
        envelope = encrypt_secret_artifact(
            b"secret",
            data_key=data_key,
            aad=_aad(),
            nonce_reservation=_reservation(),
        )
        ciphertext = bytearray(base64.b64decode(envelope.ciphertext_b64))
        ciphertext[0] ^= 0x01
        tampered = replace(
            envelope,
            ciphertext_b64=base64.b64encode(ciphertext).decode("ascii"),
        )
        with self.assertRaises(ArtifactIntegrityError):
            decrypt_secret_artifact(tampered, data_key=data_key, aad=_aad())

    def test_explicit_tag_metadata_is_verified(self) -> None:
        data_key = generate_data_key()
        envelope = encrypt_secret_artifact(
            b"secret",
            data_key=data_key,
            aad=_aad(),
            nonce_reservation=_reservation(),
        )
        tag = bytearray(base64.b64decode(envelope.tag_b64))
        self.assertEqual(len(tag), 16)
        tag[0] ^= 0x01

        with self.assertRaises(ArtifactIntegrityError):
            decrypt_secret_artifact(
                replace(
                    envelope,
                    tag_b64=base64.b64encode(tag).decode("ascii"),
                ),
                data_key=data_key,
                aad=_aad(),
            )

    def test_envelope_can_be_verified_without_decryption(self) -> None:
        envelope = encrypt_secret_artifact(
            b"secret",
            data_key=generate_data_key(),
            aad=_aad(),
            nonce_reservation=_reservation(),
        )

        nonce, ciphertext, aad_bytes = validate_secret_artifact_envelope(
            envelope,
            aad=_aad(),
        )

        self.assertEqual(nonce, _reservation().nonce)
        self.assertEqual(ciphertext, base64.b64decode(envelope.ciphertext_b64))
        self.assertEqual(
            aad_bytes,
            _aad().canonical_bytes(nonce_reservation_id="reservation-001"),
        )

    def test_wrong_key_is_rejected(self) -> None:
        envelope = encrypt_secret_artifact(
            b"secret",
            data_key=generate_data_key(),
            aad=_aad(),
            nonce_reservation=_reservation(),
        )
        with self.assertRaises(ArtifactIntegrityError):
            decrypt_secret_artifact(
                envelope,
                data_key=generate_data_key(),
                aad=_aad(),
            )

    def test_nonce_must_be_durably_reserved(self) -> None:
        with self.assertRaises(ValueError):
            NonceReservation(
                reservation_id="reservation-001",
                nonce=b"\x01" * 12,
                durable=False,
            )

    def test_non_secret_classification_is_rejected(self) -> None:
        aad = replace(_aad(), classification=ArtifactClassification.SENSITIVE)
        with self.assertRaises(ValueError):
            encrypt_secret_artifact(
                b"secret",
                data_key=generate_data_key(),
                aad=aad,
                nonce_reservation=_reservation(),
            )

    def test_key_reference_is_authenticated(self) -> None:
        data_key = generate_data_key()
        envelope = encrypt_secret_artifact(
            b"secret",
            data_key=data_key,
            aad=_aad(),
            nonce_reservation=_reservation(),
        )
        changed_context = replace(
            _aad(),
            key_reference="vault://project-001/key-002",
        )
        with self.assertRaises(ArtifactIntegrityError):
            decrypt_secret_artifact(
                envelope,
                data_key=data_key,
                aad=changed_context,
            )


if __name__ == "__main__":
    unittest.main()
