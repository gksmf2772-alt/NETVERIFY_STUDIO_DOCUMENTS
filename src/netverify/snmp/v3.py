"""SNMPv3 USM SHA-256 authentication and AES-128 privacy primitives."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, runtime_checkable

from cryptography.hazmat.decrepit.ciphers.modes import CFB
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

from netverify.security.redaction import SecretValue

from .codec import (
    SnmpCodecError,
    SnmpCodecLimits,
    SnmpPdu,
    SnmpPduType,
    SnmpVarBind,
    _decode_integer,
    _encode_integer,
    _Reader,
    _tlv,
    decode_pdu,
    encode_pdu,
)

USM_AUTH_HMAC_SHA256_192_OID = (1, 3, 6, 1, 6, 3, 10, 1, 1, 5)
USM_PRIV_AES128_OID = (1, 3, 6, 1, 6, 3, 10, 1, 2, 4)
USM_STATS_UNSUPPORTED_SEC_LEVELS = (1, 3, 6, 1, 6, 3, 15, 1, 1, 1, 0)
USM_STATS_NOT_IN_TIME_WINDOWS = (1, 3, 6, 1, 6, 3, 15, 1, 1, 2, 0)
USM_STATS_UNKNOWN_USER_NAMES = (1, 3, 6, 1, 6, 3, 15, 1, 1, 3, 0)
USM_STATS_UNKNOWN_ENGINE_IDS = (1, 3, 6, 1, 6, 3, 15, 1, 1, 4, 0)
USM_STATS_WRONG_DIGESTS = (1, 3, 6, 1, 6, 3, 15, 1, 1, 5, 0)
USM_STATS_DECRYPTION_ERRORS = (1, 3, 6, 1, 6, 3, 15, 1, 1, 6, 0)

_AUTH_PARAMETERS_BYTES = 24
_PRIVACY_PARAMETERS_BYTES = 8
_PASSWORD_EXPANSION_BYTES = 1024 * 1024
_USM_SECURITY_MODEL = 3
_FLAG_AUTH = 0x01
_FLAG_PRIV = 0x02
_FLAG_REPORTABLE = 0x04


class SnmpV3Error(ValueError):
    def __init__(self, code: str, message: str, *, cause_code: str | None = None) -> None:
        self.code = code
        self.cause_code = cause_code
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class UsmCredentials:
    user_name: bytes
    auth_passphrase: SecretValue
    privacy_passphrase: SecretValue

    def __post_init__(self) -> None:
        if not isinstance(self.user_name, bytes) or not 1 <= len(self.user_name) <= 32:
            raise ValueError("USM user name must contain 1 through 32 bytes")
        if not isinstance(self.auth_passphrase, SecretValue):
            raise TypeError("USM auth passphrase must be SecretValue")
        if not isinstance(self.privacy_passphrase, SecretValue):
            raise TypeError("USM privacy passphrase must be SecretValue")
        _validate_passphrase(self.auth_passphrase.reveal_bytes())
        _validate_passphrase(self.privacy_passphrase.reveal_bytes())


@dataclass(frozen=True, slots=True)
class UsmEngineState:
    engine_id: bytes
    engine_boots: int
    engine_time: int

    def __post_init__(self) -> None:
        if not isinstance(self.engine_id, bytes) or not 5 <= len(self.engine_id) <= 32:
            raise ValueError("USM engine ID must contain 5 through 32 bytes")
        for label, value in (
            ("engine boots", self.engine_boots),
            ("engine time", self.engine_time),
        ):
            if (
                isinstance(value, bool)
                or not isinstance(value, int)
                or not 0 <= value <= 0x7FFFFFFF
            ):
                raise ValueError(f"USM {label} must fit 31 unsigned bits")


@dataclass(frozen=True, slots=True)
class UsmLocalizedKeys:
    auth_key: bytes
    privacy_key: bytes

    def __post_init__(self) -> None:
        if len(self.auth_key) != 32 or len(self.privacy_key) != 32:
            raise ValueError("USM SHA-256 localized keys must contain 32 bytes")


@dataclass(frozen=True, slots=True)
class SnmpV3Message:
    message_id: int
    max_size: int
    flags: int
    engine_id: bytes
    engine_boots: int
    engine_time: int
    user_name: bytes
    authentication_parameters: bytes
    privacy_parameters: bytes
    context_engine_id: bytes
    context_name: bytes
    pdu: SnmpPdu
    authenticated: bool
    encrypted: bool
    raw_pdu: bytes
    raw: bytes

    @property
    def reportable(self) -> bool:
        return bool(self.flags & _FLAG_REPORTABLE)

    @property
    def raw_sha256(self) -> str:
        return hashlib.sha256(self.raw).hexdigest()


@runtime_checkable
class UsmSaltStore(Protocol):
    def reserve(self, localized_key_id: str) -> int: ...


class SqliteUsmSaltStore:
    """Durably reserve monotonically increasing 64-bit salts per localized key."""

    def __init__(self, path: str | Path, *, initial_salt: int | None = None) -> None:
        self._path = Path(path)
        if not self._path.is_absolute():
            raise ValueError("USM salt database path must be absolute")
        if not self._path.parent.is_dir():
            raise ValueError("USM salt database parent must exist")
        if initial_salt is not None and (
            isinstance(initial_salt, bool)
            or not isinstance(initial_salt, int)
            or not 0 <= initial_salt < (1 << 64)
        ):
            raise ValueError("initial USM salt must fit 64 unsigned bits")
        self._initial_salt = secrets.randbits(64) if initial_salt is None else initial_salt
        self._connection = sqlite3.connect(self._path, isolation_level=None)
        self._closed = False
        self._connection.execute("PRAGMA journal_mode=WAL")
        self._connection.execute("PRAGMA busy_timeout=5000")
        self._connection.execute(
            """
            CREATE TABLE IF NOT EXISTS usm_salt_reservation (
                localized_key_id TEXT PRIMARY KEY,
                last_salt_hex TEXT NOT NULL
            ) STRICT
            """
        )

    def reserve(self, localized_key_id: str) -> int:
        self._require_open()
        if (
            not isinstance(localized_key_id, str)
            or len(localized_key_id) != 64
            or any(character not in "0123456789abcdef" for character in localized_key_id)
        ):
            raise ValueError("localized key ID must be a lowercase SHA-256 digest")
        self._connection.execute("BEGIN IMMEDIATE")
        try:
            row = self._connection.execute(
                "SELECT last_salt_hex FROM usm_salt_reservation WHERE localized_key_id = ?",
                (localized_key_id,),
            ).fetchone()
            if row is None:
                salt = self._initial_salt
                self._connection.execute(
                    """
                    INSERT INTO usm_salt_reservation(localized_key_id, last_salt_hex)
                    VALUES (?, ?)
                    """,
                    (localized_key_id, f"{salt:016x}"),
                )
            else:
                previous = int(row[0], 16)
                if previous == (1 << 64) - 1:
                    raise SnmpV3Error(
                        "SNMP_USM_SALT_EXHAUSTED",
                        "USM privacy salt space is exhausted for this localized key",
                    )
                salt = previous + 1
                self._connection.execute(
                    """
                    UPDATE usm_salt_reservation
                    SET last_salt_hex = ?
                    WHERE localized_key_id = ?
                    """,
                    (f"{salt:016x}", localized_key_id),
                )
            self._connection.execute("COMMIT")
            return salt
        except Exception:
            self._connection.execute("ROLLBACK")
            raise

    def close(self) -> None:
        if self._closed:
            return
        self._connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        self._connection.close()
        self._closed = True

    def _require_open(self) -> None:
        if self._closed:
            raise SnmpV3Error("SNMP_USM_SALT_STORE_CLOSED", "USM salt store is closed")


def password_to_key_sha256(passphrase: SecretValue | bytes) -> bytes:
    raw = passphrase.reveal_bytes() if isinstance(passphrase, SecretValue) else passphrase
    _validate_passphrase(raw)
    digest = hashlib.sha256()
    remaining = _PASSWORD_EXPANSION_BYTES
    offset = 0
    while remaining:
        chunk_size = min(65536, remaining)
        repeats = (chunk_size + len(raw) - 1) // len(raw) + 1
        expanded = (raw[offset:] + raw * repeats)[:chunk_size]
        digest.update(expanded)
        offset = (offset + chunk_size) % len(raw)
        remaining -= chunk_size
    return digest.digest()


def localize_key_sha256(key: bytes, engine_id: bytes) -> bytes:
    if not isinstance(key, bytes) or len(key) != 32:
        raise ValueError("USM SHA-256 Ku must contain 32 bytes")
    if not isinstance(engine_id, bytes) or not 5 <= len(engine_id) <= 32:
        raise ValueError("USM engine ID must contain 5 through 32 bytes")
    return hashlib.sha256(key + engine_id + key).digest()


def derive_localized_keys(
    credentials: UsmCredentials,
    engine_id: bytes,
) -> UsmLocalizedKeys:
    if not isinstance(credentials, UsmCredentials):
        raise TypeError("credentials must be UsmCredentials")
    return UsmLocalizedKeys(
        auth_key=localize_key_sha256(
            password_to_key_sha256(credentials.auth_passphrase),
            engine_id,
        ),
        privacy_key=localize_key_sha256(
            password_to_key_sha256(credentials.privacy_passphrase),
            engine_id,
        ),
    )


def localized_key_id(engine_id: bytes, privacy_key: bytes) -> str:
    if not isinstance(engine_id, bytes) or not isinstance(privacy_key, bytes):
        raise TypeError("engine ID and privacy key must be bytes")
    return hashlib.sha256(engine_id + privacy_key).hexdigest()


def encode_v3_discovery(
    *,
    message_id: int,
    request_id: int,
    varbinds: tuple[SnmpVarBind, ...],
    max_size: int = 65507,
) -> bytes:
    pdu = encode_pdu(
        pdu_type=SnmpPduType.GET_REQUEST,
        request_id=request_id,
        varbinds=varbinds,
    )
    return _encode_v3(
        message_id=message_id,
        max_size=max_size,
        flags=_FLAG_REPORTABLE,
        engine_id=b"",
        engine_boots=0,
        engine_time=0,
        user_name=b"",
        authentication_parameters=b"",
        privacy_parameters=b"",
        context_engine_id=b"",
        context_name=b"",
        pdu=pdu,
        auth_key=None,
        privacy_key=None,
    )


def encode_v3_message(
    *,
    message_id: int,
    max_size: int,
    reportable: bool,
    engine: UsmEngineState,
    user_name: bytes,
    keys: UsmLocalizedKeys,
    salt: int,
    context_engine_id: bytes,
    context_name: bytes,
    pdu_type: SnmpPduType,
    request_id: int,
    error_status: int = 0,
    error_index: int = 0,
    varbinds: tuple[SnmpVarBind, ...] = (),
) -> bytes:
    if not isinstance(engine, UsmEngineState):
        raise TypeError("engine must be UsmEngineState")
    if not isinstance(keys, UsmLocalizedKeys):
        raise TypeError("keys must be UsmLocalizedKeys")
    if not isinstance(user_name, bytes) or not 1 <= len(user_name) <= 32:
        raise ValueError("USM user name must contain 1 through 32 bytes")
    if isinstance(salt, bool) or not isinstance(salt, int) or not 0 <= salt < 1 << 64:
        raise ValueError("USM privacy salt must fit 64 unsigned bits")
    pdu = encode_pdu(
        pdu_type=pdu_type,
        request_id=request_id,
        error_status=error_status,
        error_index=error_index,
        varbinds=varbinds,
    )
    flags = _FLAG_AUTH | _FLAG_PRIV | (_FLAG_REPORTABLE if reportable else 0)
    return _encode_v3(
        message_id=message_id,
        max_size=max_size,
        flags=flags,
        engine_id=engine.engine_id,
        engine_boots=engine.engine_boots,
        engine_time=engine.engine_time,
        user_name=user_name,
        authentication_parameters=b"\x00" * _AUTH_PARAMETERS_BYTES,
        privacy_parameters=salt.to_bytes(8, "big"),
        context_engine_id=context_engine_id,
        context_name=context_name,
        pdu=pdu,
        auth_key=keys.auth_key,
        privacy_key=keys.privacy_key,
    )


def encode_v3_report(
    *,
    message_id: int,
    request_id: int,
    engine: UsmEngineState,
    report_varbind: SnmpVarBind,
    max_size: int = 65507,
    user_name: bytes = b"",
    keys: UsmLocalizedKeys | None = None,
    salt: int | None = None,
) -> bytes:
    if keys is None:
        pdu = encode_pdu(
            pdu_type=SnmpPduType.REPORT,
            request_id=request_id,
            varbinds=(report_varbind,),
        )
        return _encode_v3(
            message_id=message_id,
            max_size=max_size,
            flags=0,
            engine_id=engine.engine_id,
            engine_boots=engine.engine_boots,
            engine_time=engine.engine_time,
            user_name=user_name,
            authentication_parameters=b"",
            privacy_parameters=b"",
            context_engine_id=engine.engine_id,
            context_name=b"",
            pdu=pdu,
            auth_key=None,
            privacy_key=None,
        )
    if salt is None:
        raise ValueError("authenticated report requires a privacy salt")
    return encode_v3_message(
        message_id=message_id,
        max_size=max_size,
        reportable=False,
        engine=engine,
        user_name=user_name,
        keys=keys,
        salt=salt,
        context_engine_id=engine.engine_id,
        context_name=b"",
        pdu_type=SnmpPduType.REPORT,
        request_id=request_id,
        varbinds=(report_varbind,),
    )


def encode_v3_authenticated_report(
    *,
    message_id: int,
    request_id: int,
    engine: UsmEngineState,
    report_varbind: SnmpVarBind,
    user_name: bytes,
    keys: UsmLocalizedKeys,
    max_size: int = 65507,
) -> bytes:
    pdu = encode_pdu(
        pdu_type=SnmpPduType.REPORT,
        request_id=request_id,
        varbinds=(report_varbind,),
    )
    return _encode_v3(
        message_id=message_id,
        max_size=max_size,
        flags=_FLAG_AUTH,
        engine_id=engine.engine_id,
        engine_boots=engine.engine_boots,
        engine_time=engine.engine_time,
        user_name=user_name,
        authentication_parameters=b"\x00" * _AUTH_PARAMETERS_BYTES,
        privacy_parameters=b"",
        context_engine_id=engine.engine_id,
        context_name=b"",
        pdu=pdu,
        auth_key=keys.auth_key,
        privacy_key=None,
    )


def decode_v3_message(
    raw: bytes,
    *,
    keys: UsmLocalizedKeys | None = None,
    limits: SnmpCodecLimits | None = None,
) -> SnmpV3Message:
    if not isinstance(raw, bytes):
        raise TypeError("raw SNMPv3 message must be bytes")
    active_limits = limits or SnmpCodecLimits()
    try:
        (
            message_id,
            max_size,
            flags,
            engine_id,
            engine_boots,
            engine_time,
            user_name,
            authentication_parameters,
            authentication_offset,
            privacy_parameters,
            data_tag,
            data_bytes,
            data_offset,
        ) = _parse_v3_envelope(raw, active_limits)
    except SnmpCodecError as cause:
        raise SnmpV3Error(
            "SNMP_V3_BER_MALFORMED",
            "SNMPv3 envelope is malformed",
            cause_code=cause.code,
        ) from cause
    authenticated = bool(flags & _FLAG_AUTH)
    encrypted = bool(flags & _FLAG_PRIV)
    if encrypted and not authenticated:
        raise SnmpV3Error(
            "SNMP_USM_SECURITY_LEVEL_INVALID",
            "SNMPv3 privacy requires authentication",
        )
    if authenticated:
        if keys is None:
            raise SnmpV3Error(
                "SNMP_USM_KEYS_REQUIRED",
                "localized USM keys are required to verify this message",
            )
        if len(authentication_parameters) != _AUTH_PARAMETERS_BYTES:
            raise SnmpV3Error(
                "SNMP_USM_AUTH_PARAMETERS_INVALID",
                "USM authentication parameters must contain 24 bytes",
            )
        zeroed = bytearray(raw)
        zeroed[authentication_offset : authentication_offset + _AUTH_PARAMETERS_BYTES] = (
            b"\x00" * _AUTH_PARAMETERS_BYTES
        )
        expected = hmac.new(keys.auth_key, zeroed, hashlib.sha256).digest()[:24]
        if not hmac.compare_digest(expected, authentication_parameters):
            raise SnmpV3Error(
                "SNMP_USM_AUTH_FAILED",
                "SNMPv3 USM authentication digest did not verify",
            )
    elif authentication_parameters:
        raise SnmpV3Error(
            "SNMP_USM_AUTH_PARAMETERS_INVALID",
            "unauthenticated SNMPv3 message must have empty authentication parameters",
        )

    if encrypted:
        if keys is None:
            raise SnmpV3Error("SNMP_USM_KEYS_REQUIRED", "USM privacy key is required")
        if data_tag != 0x04 or len(privacy_parameters) != _PRIVACY_PARAMETERS_BYTES:
            raise SnmpV3Error(
                "SNMP_USM_PRIVACY_PARAMETERS_INVALID",
                "encrypted SNMPv3 message needs OCTET STRING data and 8-byte salt",
            )
        iv = engine_boots.to_bytes(4, "big") + engine_time.to_bytes(4, "big") + privacy_parameters
        scoped_raw = _aes_cfb(keys.privacy_key[:16], iv, data_bytes, encrypt=False)
        try:
            scoped_reader = _Reader(scoped_raw, active_limits)
            _, scoped_bytes, scoped_offset = scoped_reader.read_tlv(0x30)
            scoped_reader.require_end()
        except SnmpCodecError as cause:
            raise SnmpV3Error(
                "SNMP_USM_DECRYPT_FAILED",
                "decrypted scoped PDU is malformed",
                cause_code=cause.code,
            ) from cause
    else:
        if privacy_parameters:
            raise SnmpV3Error(
                "SNMP_USM_PRIVACY_PARAMETERS_INVALID",
                "unprivileged SNMPv3 message must have empty privacy parameters",
            )
        if data_tag != 0x30:
            raise SnmpV3Error(
                "SNMP_V3_SCOPED_PDU_INVALID",
                "plaintext SNMPv3 data must be a scoped PDU sequence",
            )
        scoped_bytes = data_bytes
        scoped_offset = data_offset

    try:
        scoped = _Reader(scoped_bytes, active_limits, base_offset=scoped_offset, depth=2)
        _, context_engine_id, _ = scoped.read_tlv(0x04)
        _, context_name, _ = scoped.read_tlv(0x04)
        pdu_tag, pdu_bytes, _ = scoped.read_tlv()
        scoped.require_end()
        raw_pdu = _tlv(pdu_tag, pdu_bytes)
        pdu = decode_pdu(raw_pdu, limits=active_limits)
    except SnmpCodecError as cause:
        raise SnmpV3Error(
            "SNMP_V3_SCOPED_PDU_INVALID",
            "SNMPv3 scoped PDU is malformed",
            cause_code=cause.code,
        ) from cause
    return SnmpV3Message(
        message_id=message_id,
        max_size=max_size,
        flags=flags,
        engine_id=engine_id,
        engine_boots=engine_boots,
        engine_time=engine_time,
        user_name=user_name,
        authentication_parameters=authentication_parameters,
        privacy_parameters=privacy_parameters,
        context_engine_id=context_engine_id,
        context_name=context_name,
        pdu=pdu,
        authenticated=authenticated,
        encrypted=encrypted,
        raw_pdu=raw_pdu,
        raw=raw,
    )


def _encode_v3(
    *,
    message_id: int,
    max_size: int,
    flags: int,
    engine_id: bytes,
    engine_boots: int,
    engine_time: int,
    user_name: bytes,
    authentication_parameters: bytes,
    privacy_parameters: bytes,
    context_engine_id: bytes,
    context_name: bytes,
    pdu: bytes,
    auth_key: bytes | None,
    privacy_key: bytes | None,
) -> bytes:
    _validate_header(message_id, max_size, flags)
    for label, value in (
        ("engine ID", engine_id),
        ("user name", user_name),
        ("authentication parameters", authentication_parameters),
        ("privacy parameters", privacy_parameters),
        ("context engine ID", context_engine_id),
        ("context name", context_name),
    ):
        if not isinstance(value, bytes):
            raise TypeError(f"USM {label} must be bytes")
    for label, value in (("engine boots", engine_boots), ("engine time", engine_time)):
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 0x7FFFFFFF:
            raise ValueError(f"USM {label} must fit 31 unsigned bits")
    scoped = _tlv(0x30, _tlv(0x04, context_engine_id) + _tlv(0x04, context_name) + pdu)
    if flags & _FLAG_PRIV:
        if privacy_key is None or len(privacy_key) != 32:
            raise ValueError("USM privacy requires a 32-byte localized key")
        if len(privacy_parameters) != 8:
            raise ValueError("USM privacy parameters must contain 8 bytes")
        iv = engine_boots.to_bytes(4, "big") + engine_time.to_bytes(4, "big") + privacy_parameters
        message_data = _tlv(0x04, _aes_cfb(privacy_key[:16], iv, scoped, encrypt=True))
    else:
        message_data = scoped
    header = _tlv(
        0x30,
        _tlv(0x02, _encode_integer(message_id))
        + _tlv(0x02, _encode_integer(max_size))
        + _tlv(0x04, bytes((flags,)))
        + _tlv(0x02, _encode_integer(_USM_SECURITY_MODEL)),
    )
    usm = _tlv(
        0x30,
        _tlv(0x04, engine_id)
        + _tlv(0x02, _encode_integer(engine_boots))
        + _tlv(0x02, _encode_integer(engine_time))
        + _tlv(0x04, user_name)
        + _tlv(0x04, authentication_parameters)
        + _tlv(0x04, privacy_parameters),
    )
    message = _tlv(
        0x30,
        _tlv(0x02, _encode_integer(3)) + header + _tlv(0x04, usm) + message_data,
    )
    if flags & _FLAG_AUTH:
        if auth_key is None or len(auth_key) != 32:
            raise ValueError("USM authentication requires a 32-byte localized key")
        if authentication_parameters != b"\x00" * _AUTH_PARAMETERS_BYTES:
            raise ValueError("USM authenticated encoding requires a zeroed 24-byte field")
        parsed = _parse_v3_envelope(message, SnmpCodecLimits())
        authentication_offset = parsed[8]
        digest = hmac.new(auth_key, message, hashlib.sha256).digest()[:24]
        mutable = bytearray(message)
        mutable[authentication_offset : authentication_offset + 24] = digest
        message = bytes(mutable)
    return message


def _parse_v3_envelope(
    raw: bytes,
    limits: SnmpCodecLimits,
) -> tuple[
    int,
    int,
    int,
    bytes,
    int,
    int,
    bytes,
    bytes,
    int,
    bytes,
    int,
    bytes,
    int,
]:
    if not raw or len(raw) > limits.max_message_bytes:
        raise SnmpCodecError("SNMP_MESSAGE_SIZE_INVALID", "invalid SNMPv3 message size")
    root = _Reader(raw, limits)
    _, envelope_bytes, envelope_offset = root.read_tlv(0x30)
    root.require_end()
    envelope = root.child(envelope_bytes, envelope_offset)
    _, version_bytes, version_offset = envelope.read_tlv(0x02)
    if _decode_integer(version_bytes, version_offset) != 3:
        raise SnmpCodecError(
            "SNMP_VERSION_UNSUPPORTED",
            "SNMPv3 message must use version 3",
            offset=version_offset,
        )
    _, header_bytes, header_offset = envelope.read_tlv(0x30)
    header = envelope.child(header_bytes, header_offset)
    message_id = _read_non_negative_integer(header, "message ID")
    max_size = _read_non_negative_integer(header, "maximum message size")
    _, flags_bytes, flags_offset = header.read_tlv(0x04)
    if len(flags_bytes) != 1 or flags_bytes[0] & ~0x07:
        raise SnmpCodecError(
            "SNMP_V3_FLAGS_INVALID",
            "SNMPv3 flags must contain one supported octet",
            offset=flags_offset,
        )
    flags = flags_bytes[0]
    security_model = _read_non_negative_integer(header, "security model")
    if security_model != _USM_SECURITY_MODEL:
        raise SnmpCodecError(
            "SNMP_V3_SECURITY_MODEL_UNSUPPORTED",
            "only SNMPv3 USM security model is supported",
        )
    header.require_end()
    _validate_header(message_id, max_size, flags)

    _, security_bytes, security_offset = envelope.read_tlv(0x04)
    security_outer = envelope.child(security_bytes, security_offset)
    _, usm_bytes, usm_offset = security_outer.read_tlv(0x30)
    security_outer.require_end()
    usm = security_outer.child(usm_bytes, usm_offset)
    _, engine_id, _ = usm.read_tlv(0x04)
    engine_boots = _read_non_negative_integer(usm, "engine boots")
    engine_time = _read_non_negative_integer(usm, "engine time")
    _, user_name, _ = usm.read_tlv(0x04)
    _, authentication_parameters, authentication_offset = usm.read_tlv(0x04)
    _, privacy_parameters, _ = usm.read_tlv(0x04)
    usm.require_end()
    data_tag, data_bytes, data_offset = envelope.read_tlv()
    envelope.require_end()
    return (
        message_id,
        max_size,
        flags,
        engine_id,
        engine_boots,
        engine_time,
        user_name,
        authentication_parameters,
        authentication_offset,
        privacy_parameters,
        data_tag,
        data_bytes,
        data_offset,
    )


def _validate_header(message_id: int, max_size: int, flags: int) -> None:
    if (
        isinstance(message_id, bool)
        or not isinstance(message_id, int)
        or not 0 <= message_id <= 0x7FFFFFFF
    ):
        raise ValueError("SNMPv3 message ID must fit 31 unsigned bits")
    if (
        isinstance(max_size, bool)
        or not isinstance(max_size, int)
        or not 484 <= max_size <= 0x7FFFFFFF
    ):
        raise ValueError("SNMPv3 maximum message size must be from 484 through 2^31-1")
    if isinstance(flags, bool) or not isinstance(flags, int) or flags & ~0x07:
        raise ValueError("SNMPv3 flags are invalid")
    if flags & _FLAG_PRIV and not flags & _FLAG_AUTH:
        raise ValueError("SNMPv3 privacy requires authentication")


def _read_non_negative_integer(reader: _Reader, label: str) -> int:
    _, raw, offset = reader.read_tlv(0x02)
    value = _decode_integer(raw, offset)
    if value < 0 or value > 0x7FFFFFFF:
        raise SnmpCodecError(
            "SNMP_V3_INTEGER_INVALID",
            f"SNMPv3 {label} must fit 31 unsigned bits",
            offset=offset,
        )
    return value


def _aes_cfb(key: bytes, iv: bytes, data: bytes, *, encrypt: bool) -> bytes:
    if len(key) != 16 or len(iv) != 16:
        raise ValueError("AES-128-CFB needs a 16-byte key and IV")
    operation = Cipher(algorithms.AES(key), CFB(iv)).encryptor()
    if not encrypt:
        operation = Cipher(algorithms.AES(key), CFB(iv)).decryptor()
    return operation.update(data) + operation.finalize()


def _validate_passphrase(raw: bytes) -> None:
    if not isinstance(raw, bytes) or not 8 <= len(raw) <= 255:
        raise ValueError("USM passphrase must contain 8 through 255 bytes")
