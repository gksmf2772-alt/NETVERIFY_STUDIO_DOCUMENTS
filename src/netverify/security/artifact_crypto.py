"""AES-256-GCM envelope for SECRET_BEARING evidence artifacts."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
from dataclasses import dataclass
from enum import Enum

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_AES_256_KEY_BYTES = 32
_GCM_NONCE_BYTES = 12
_GCM_TAG_BYTES = 16
_SHA256_LENGTH = 64


class ArtifactClassification(str, Enum):
    """Normative artifact classifications."""

    INTERNAL = "INTERNAL"
    SENSITIVE = "SENSITIVE"
    SECRET_BEARING = "SECRET_BEARING"


@dataclass(frozen=True, slots=True)
class ArtifactAad:
    """Metadata authenticated with, but not encrypted into, an artifact."""

    project_id: str
    artifact_id: str
    schema_version: str
    classification: ArtifactClassification
    provenance_hash: str
    key_reference: str

    def __post_init__(self) -> None:
        for field_name, value in (
            ("project_id", self.project_id),
            ("artifact_id", self.artifact_id),
            ("schema_version", self.schema_version),
            ("key_reference", self.key_reference),
        ):
            if not value.strip():
                raise ValueError(f"{field_name} is required")
        if len(self.provenance_hash) != _SHA256_LENGTH or any(
            character not in "0123456789abcdef" for character in self.provenance_hash
        ):
            raise ValueError("provenance_hash must be a lowercase SHA-256 digest")

    def canonical_bytes(self, *, nonce_reservation_id: str) -> bytes:
        if not nonce_reservation_id.strip():
            raise ValueError("nonce_reservation_id is required")
        payload = {
            "artifact_id": self.artifact_id,
            "classification": self.classification.value,
            "key_reference": self.key_reference,
            "nonce_reservation_id": nonce_reservation_id,
            "project_id": self.project_id,
            "provenance_hash": self.provenance_hash,
            "schema_version": self.schema_version,
        }
        return json.dumps(
            payload,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")


@dataclass(frozen=True, slots=True)
class NonceReservation:
    """A nonce that the storage layer durably reserved before encryption."""

    reservation_id: str
    nonce: bytes
    durable: bool

    def __post_init__(self) -> None:
        if not self.reservation_id.strip():
            raise ValueError("nonce reservation_id is required")
        if len(self.nonce) != _GCM_NONCE_BYTES:
            raise ValueError("AES-GCM nonce must be exactly 12 bytes")
        if not self.durable:
            raise ValueError("nonce must be durably reserved before encryption")


@dataclass(frozen=True, slots=True)
class EncryptedArtifact:
    """Serializable ciphertext envelope. It contains no plaintext hash."""

    algorithm: str
    key_reference: str
    nonce_reservation_id: str
    nonce_b64: str
    ciphertext_b64: str
    ciphertext_sha256: str
    tag_b64: str
    tag_sha256: str
    aad_sha256: str

    def to_dict(self) -> dict[str, str]:
        return {
            "aad_sha256": self.aad_sha256,
            "algorithm": self.algorithm,
            "ciphertext_b64": self.ciphertext_b64,
            "ciphertext_sha256": self.ciphertext_sha256,
            "key_reference": self.key_reference,
            "nonce_b64": self.nonce_b64,
            "nonce_reservation_id": self.nonce_reservation_id,
            "tag_b64": self.tag_b64,
            "tag_sha256": self.tag_sha256,
        }

    def to_json_bytes(self) -> bytes:
        return json.dumps(
            self.to_dict(),
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")


class ArtifactIntegrityError(ValueError):
    """Ciphertext, AAD, key, or envelope integrity verification failed."""


def generate_data_key() -> bytes:
    """Generate a fresh AES-256 data key."""

    return secrets.token_bytes(_AES_256_KEY_BYTES)


def _validate_key(data_key: bytes) -> None:
    if len(data_key) != _AES_256_KEY_BYTES:
        raise ValueError("AES-256-GCM data key must be exactly 32 bytes")


def _decode_b64(value: str, field_name: str) -> bytes:
    try:
        return base64.b64decode(value, validate=True)
    except (ValueError, TypeError) as exc:
        raise ArtifactIntegrityError(f"invalid {field_name}") from exc


def encrypt_secret_artifact(
    plaintext: bytes,
    *,
    data_key: bytes,
    aad: ArtifactAad,
    nonce_reservation: NonceReservation,
) -> EncryptedArtifact:
    """Encrypt secret evidence after durable nonce reservation."""

    _validate_key(data_key)
    if aad.classification is not ArtifactClassification.SECRET_BEARING:
        raise ValueError("secret artifact encryption requires SECRET_BEARING classification")
    if not plaintext:
        raise ValueError("secret artifact plaintext cannot be empty")

    aad_bytes = aad.canonical_bytes(nonce_reservation_id=nonce_reservation.reservation_id)
    ciphertext = AESGCM(data_key).encrypt(
        nonce_reservation.nonce,
        plaintext,
        aad_bytes,
    )
    tag = ciphertext[-_GCM_TAG_BYTES:]
    return EncryptedArtifact(
        algorithm="AES-256-GCM",
        key_reference=aad.key_reference,
        nonce_reservation_id=nonce_reservation.reservation_id,
        nonce_b64=base64.b64encode(nonce_reservation.nonce).decode("ascii"),
        ciphertext_b64=base64.b64encode(ciphertext).decode("ascii"),
        ciphertext_sha256=hashlib.sha256(ciphertext).hexdigest(),
        tag_b64=base64.b64encode(tag).decode("ascii"),
        tag_sha256=hashlib.sha256(tag).hexdigest(),
        aad_sha256=hashlib.sha256(aad_bytes).hexdigest(),
    )


def decrypt_secret_artifact(
    envelope: EncryptedArtifact,
    *,
    data_key: bytes,
    aad: ArtifactAad,
) -> bytes:
    """Decrypt only after envelope and AAD hashes pass."""

    _validate_key(data_key)
    nonce, ciphertext, aad_bytes = validate_secret_artifact_envelope(
        envelope,
        aad=aad,
    )

    try:
        return AESGCM(data_key).decrypt(nonce, ciphertext, aad_bytes)
    except InvalidTag as exc:
        raise ArtifactIntegrityError("artifact authentication tag verification failed") from exc


def validate_secret_artifact_envelope(
    envelope: EncryptedArtifact,
    *,
    aad: ArtifactAad,
) -> tuple[bytes, bytes, bytes]:
    """Validate the serialized AES-GCM envelope without revealing plaintext."""

    if not isinstance(envelope, EncryptedArtifact):
        raise TypeError("envelope must be EncryptedArtifact")
    if not isinstance(aad, ArtifactAad):
        raise TypeError("aad must be ArtifactAad")
    if envelope.algorithm != "AES-256-GCM":
        raise ArtifactIntegrityError("unsupported artifact algorithm")

    nonce = _decode_b64(envelope.nonce_b64, "nonce")
    ciphertext = _decode_b64(envelope.ciphertext_b64, "ciphertext")
    tag = _decode_b64(envelope.tag_b64, "tag")
    if len(nonce) != _GCM_NONCE_BYTES:
        raise ArtifactIntegrityError("invalid AES-GCM nonce length")
    if len(tag) != _GCM_TAG_BYTES:
        raise ArtifactIntegrityError("invalid AES-GCM tag length")

    if envelope.key_reference != aad.key_reference:
        raise ArtifactIntegrityError("artifact key reference does not match the context")
    aad_bytes = aad.canonical_bytes(nonce_reservation_id=envelope.nonce_reservation_id)
    if not secrets.compare_digest(
        hashlib.sha256(aad_bytes).hexdigest(),
        envelope.aad_sha256,
    ):
        raise ArtifactIntegrityError("artifact AAD does not match the envelope")
    if not secrets.compare_digest(
        hashlib.sha256(ciphertext).hexdigest(),
        envelope.ciphertext_sha256,
    ):
        raise ArtifactIntegrityError("artifact ciphertext hash mismatch")
    if not secrets.compare_digest(hashlib.sha256(tag).hexdigest(), envelope.tag_sha256):
        raise ArtifactIntegrityError("artifact tag hash mismatch")
    if len(ciphertext) < _GCM_TAG_BYTES or not secrets.compare_digest(
        ciphertext[-_GCM_TAG_BYTES:], tag
    ):
        raise ArtifactIntegrityError("artifact tag does not match the ciphertext")
    return nonce, ciphertext, aad_bytes


def envelope_contains_plaintext(envelope: EncryptedArtifact, plaintext: bytes) -> bool:
    """Test helper used by canary checks without exposing decoded content."""

    serialized: bytes = envelope.to_json_bytes()
    return plaintext in serialized
