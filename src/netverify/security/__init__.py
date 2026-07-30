"""Secret redaction, evidence encryption, and Windows key protection."""

from .artifact_crypto import (
    ArtifactAad,
    ArtifactClassification,
    ArtifactIntegrityError,
    EncryptedArtifact,
    NonceReservation,
    decrypt_secret_artifact,
    encrypt_secret_artifact,
    generate_data_key,
)
from .dpapi import (
    DpapiContextMismatch,
    DpapiError,
    DpapiUnavailableError,
    WrappedDataKey,
    unwrap_data_key_current_user,
    wrap_data_key_current_user,
)
from .redaction import REDACTED, SecretValue, redact_for_serialization

__all__ = [
    "REDACTED",
    "ArtifactAad",
    "ArtifactClassification",
    "ArtifactIntegrityError",
    "DpapiContextMismatch",
    "DpapiError",
    "DpapiUnavailableError",
    "EncryptedArtifact",
    "NonceReservation",
    "SecretValue",
    "WrappedDataKey",
    "decrypt_secret_artifact",
    "encrypt_secret_artifact",
    "generate_data_key",
    "redact_for_serialization",
    "unwrap_data_key_current_user",
    "wrap_data_key_current_user",
]
