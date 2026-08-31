"""Loopback SNMP v1/v2c/v3 Trap and Inform receiver/originator."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import ipaddress
import json
import random
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Literal

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from netverify.security.redaction import SecretValue
from netverify.storage import (
    BulkObservation,
    BulkObservationStore,
    RepositoryError,
    canonical_json,
    new_uuid7,
)

from .codec import (
    SnmpCodecError,
    SnmpCodecLimits,
    SnmpMessage,
    SnmpPduType,
    SnmpV1Trap,
    SnmpVarBind,
    SnmpVersion,
    _tlv,
    decode_message,
    decode_v1_trap,
    encode_message,
    encode_v1_trap,
    extract_community_pdu,
    oid_value,
    parse_oid,
    peek_snmp_version,
    unsigned_value,
)
from .notification_policy import (
    SnmpNotificationLegacyPolicy,
    SnmpNotificationPolicyError,
    validate_notification_legacy_policy,
)
from .v3 import (
    SnmpV3Error,
    SnmpV3Message,
    UsmCredentials,
    UsmEngineState,
    UsmLocalizedKeys,
    UsmSaltStore,
    _parse_v3_envelope,
    decode_v3_message,
    derive_localized_keys,
    encode_v3_message,
    localized_key_id,
)

_SYS_UPTIME_OID = (1, 3, 6, 1, 2, 1, 1, 3, 0)
_SNMP_TRAP_OID = (1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0)


class SnmpNotificationError(RuntimeError):
    def __init__(self, code: str, message: str, *, cause_code: str | None = None) -> None:
        self.code = code
        self.cause_code = cause_code
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class SnmpV3NotificationProfile:
    credentials: UsmCredentials = field(repr=False)
    engine: UsmEngineState
    salt_store: UsmSaltStore = field(repr=False)
    context_name: bytes = b""
    max_size: int = 65507

    def __post_init__(self) -> None:
        if not isinstance(self.credentials, UsmCredentials):
            raise TypeError("v3 notification credentials must be UsmCredentials")
        if not isinstance(self.engine, UsmEngineState):
            raise TypeError("v3 notification engine must be UsmEngineState")
        if not isinstance(self.salt_store, UsmSaltStore):
            raise TypeError("v3 notification salt_store must implement UsmSaltStore")
        if not isinstance(self.context_name, bytes) or len(self.context_name) > 32:
            raise ValueError("v3 notification context name must contain at most 32 bytes")
        if (
            isinstance(self.max_size, bool)
            or not isinstance(self.max_size, int)
            or not 484 <= self.max_size <= 65507
        ):
            raise ValueError("v3 notification max_size must be from 484 through 65507")

    def keys_for(self, engine_id: bytes) -> UsmLocalizedKeys:
        return derive_localized_keys(self.credentials, engine_id)

    def reserve_salt(self, engine_id: bytes) -> int:
        keys = self.keys_for(engine_id)
        return self.salt_store.reserve(localized_key_id(engine_id, keys.privacy_key))


@dataclass(frozen=True, slots=True)
class SnmpNotificationPlan:
    version: Literal["v1", "v2c", "v3"]
    kind: Literal["trap", "inform"]
    target_host: str
    target_port: int
    notification_oid: tuple[int, ...]
    varbinds: tuple[SnmpVarBind, ...] = ()
    count: int = 1
    rate_per_second: float = 1.0
    seed: int = 0
    retry_count: int = 0
    timeout_seconds: float = 1.0
    uptime_ticks: int = 0
    enterprise_oid: tuple[int, ...] = (1, 3, 6, 1, 4, 1)
    agent_address: str = "127.0.0.1"
    generic_trap: int = 6
    specific_trap: int = 1

    def __post_init__(self) -> None:
        if self.version not in {"v1", "v2c", "v3"}:
            raise ValueError("notification version is unsupported")
        if self.kind not in {"trap", "inform"}:
            raise ValueError("notification kind is unsupported")
        if self.version == "v1" and self.kind != "trap":
            raise ValueError("SNMP v1 supports Trap but not Inform")
        target = ipaddress.ip_address(self.target_host)
        if target.is_unspecified or target.is_multicast:
            raise ValueError("notification target must be a unicast IP address")
        if (
            isinstance(self.target_port, bool)
            or not isinstance(self.target_port, int)
            or not 1 <= self.target_port <= 65535
        ):
            raise ValueError("notification target port must be from 1 through 65535")
        object.__setattr__(self, "notification_oid", parse_oid(self.notification_oid))
        object.__setattr__(self, "enterprise_oid", parse_oid(self.enterprise_oid))
        if any(not isinstance(varbind, SnmpVarBind) for varbind in self.varbinds):
            raise TypeError("notification varbinds must be SnmpVarBind values")
        if len({varbind.oid for varbind in self.varbinds}) != len(self.varbinds):
            raise ValueError("notification varbind OIDs must be unique")
        for label, value, minimum in (
            ("count", self.count, 1),
            ("seed", self.seed, 0),
            ("retry_count", self.retry_count, 0),
            ("uptime_ticks", self.uptime_ticks, 0),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
                raise ValueError(f"notification {label} is invalid")
        for label, value in (
            ("rate", self.rate_per_second),
            ("timeout", self.timeout_seconds),
        ):
            if isinstance(value, bool) or not isinstance(value, int | float) or value <= 0:
                raise ValueError(f"notification {label} must be positive")
        try:
            address = ipaddress.ip_address(self.agent_address)
        except ValueError as cause:
            raise ValueError("v1 Trap agent address must be an IPv4 literal") from cause
        if address.version != 4:
            raise ValueError("v1 Trap agent address must be IPv4")
        if not 0 <= self.generic_trap <= 6 or not 0 <= self.specific_trap <= 0x7FFFFFFF:
            raise ValueError("v1 Trap generic/specific value is invalid")

    @property
    def plan_hash(self) -> str:
        payload = {
            "agent_address": self.agent_address,
            "count": self.count,
            "enterprise_oid": _oid_text(self.enterprise_oid),
            "generic_trap": self.generic_trap,
            "kind": self.kind,
            "notification_oid": _oid_text(self.notification_oid),
            "rate_per_second": self.rate_per_second,
            "retry_count": self.retry_count,
            "seed": self.seed,
            "specific_trap": self.specific_trap,
            "target_host": self.target_host,
            "target_port": self.target_port,
            "timeout_seconds": self.timeout_seconds,
            "uptime_ticks": self.uptime_ticks,
            "varbinds": [varbind.to_payload() for varbind in self.varbinds],
            "version": self.version,
        }
        encoded = json.dumps(
            payload,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        return hashlib.sha256(encoded).hexdigest()


@dataclass(frozen=True, slots=True)
class SnmpNotificationReceipt:
    version: str
    kind: str | None
    request_id: int | None
    source_host: str
    source_port: int
    duplicate: bool
    acknowledgement_applicable: bool
    response_sent: bool
    processing_delay_ns: int | None
    error_code: str | None
    raw_pdu_sha256: str
    observation: BulkObservation


@dataclass(frozen=True, slots=True)
class SnmpNotificationReceiverStats:
    datagrams_received: int
    accepted: int
    traps: int
    informs: int
    responses_sent: int
    response_failures: int
    duplicates: int
    auth_failures: int
    engine_failures: int
    policy_failures: int
    malformed: int


@dataclass(frozen=True, slots=True)
class SnmpNotificationSendResult:
    sequence: int
    version: str
    kind: str
    request_id: int | None
    attempts: int
    acknowledged: bool | None
    rtt_ns: int | None
    timed_out: bool
    wire_sha256: str
    observation: BulkObservation


class SnmpNotificationReceiver:
    def __init__(
        self,
        *,
        project_id: str,
        store: BulkObservationStore,
        community: SecretValue | None = None,
        secret_policy_id: str | None = None,
        legacy_policy: SnmpNotificationLegacyPolicy | None = None,
        legacy_public_key: Ed25519PublicKey | None = None,
        v3_profile: SnmpV3NotificationProfile | None = None,
        drop_inform_responses: int = 0,
        fail_inform_responses: int = 0,
        observation_id_factory: Callable[[], str] = new_uuid7,
        clock_ns: Callable[[], int] = time.time_ns,
    ) -> None:
        if not isinstance(project_id, str) or not project_id:
            raise ValueError("notification receiver project_id is required")
        if not isinstance(store, BulkObservationStore):
            raise TypeError("notification receiver store must implement BulkObservationStore")
        if community is not None and not isinstance(community, SecretValue):
            raise TypeError("notification community must be SecretValue")
        if community is not None and (
            not isinstance(secret_policy_id, str) or not secret_policy_id
        ):
            raise ValueError("legacy receiver requires a secret policy ID")
        if community is None and any(
            value is not None for value in (secret_policy_id, legacy_policy, legacy_public_key)
        ):
            raise ValueError("legacy receiver policy requires a community")
        if community is None and v3_profile is None:
            raise ValueError("notification receiver needs a legacy or v3 profile")
        if v3_profile is not None and not isinstance(v3_profile, SnmpV3NotificationProfile):
            raise TypeError("v3_profile must be SnmpV3NotificationProfile")
        for label, value in (
            ("drop_inform_responses", drop_inform_responses),
            ("fail_inform_responses", fail_inform_responses),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{label} must be non-negative")
        if not callable(observation_id_factory) or not callable(clock_ns):
            raise TypeError("notification receiver factories must be callable")
        self._project_id = project_id
        self._store = store
        self._community = community
        self._secret_policy_id = secret_policy_id
        self._legacy_policy = legacy_policy
        self._legacy_public_key = legacy_public_key
        self._v3_profile = v3_profile
        self._drop_inform_responses = drop_inform_responses
        self._fail_inform_responses = fail_inform_responses
        self._observation_id_factory = observation_id_factory
        self._clock_ns = clock_ns
        self._transport: asyncio.DatagramTransport | None = None
        self._closed = asyncio.Event()
        self._receipts: asyncio.Queue[SnmpNotificationReceipt] = asyncio.Queue()
        self._seen: set[tuple[str, str]] = set()
        self._engine_states: dict[bytes, tuple[int, int]] = {}
        self._source_times: dict[str, deque[int]] = {}
        self._datagrams_received = 0
        self._accepted = 0
        self._traps = 0
        self._informs = 0
        self._responses_sent = 0
        self._response_failures = 0
        self._duplicates = 0
        self._auth_failures = 0
        self._engine_failures = 0
        self._policy_failures = 0
        self._malformed = 0

    @classmethod
    async def start(
        cls,
        *,
        project_id: str,
        store: BulkObservationStore,
        community: SecretValue | None = None,
        secret_policy_id: str | None = None,
        legacy_policy: SnmpNotificationLegacyPolicy | None = None,
        legacy_public_key: Ed25519PublicKey | None = None,
        v3_profile: SnmpV3NotificationProfile | None = None,
        host: str = "127.0.0.1",
        port: int = 0,
        drop_inform_responses: int = 0,
        fail_inform_responses: int = 0,
        observation_id_factory: Callable[[], str] = new_uuid7,
        clock_ns: Callable[[], int] = time.time_ns,
    ) -> SnmpNotificationReceiver:
        address = ipaddress.ip_address(host)
        if address.version != 4 or address.is_multicast:
            raise ValueError("notification receiver host must be an IPv4 bind address")
        if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535:
            raise ValueError("notification receiver port must be from 0 through 65535")
        receiver = cls(
            project_id=project_id,
            store=store,
            community=community,
            secret_policy_id=secret_policy_id,
            legacy_policy=legacy_policy,
            legacy_public_key=legacy_public_key,
            v3_profile=v3_profile,
            drop_inform_responses=drop_inform_responses,
            fail_inform_responses=fail_inform_responses,
            observation_id_factory=observation_id_factory,
            clock_ns=clock_ns,
        )
        if community is not None:
            version = "v1" if legacy_policy is None else legacy_policy.allowed_versions[0]
            receiver._validate_legacy(version, host)
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _NotificationReceiverProtocol(receiver),
            local_addr=(host, port),
        )
        receiver._transport = transport
        return receiver

    @property
    def local_address(self) -> tuple[str, int]:
        if self._transport is None:
            raise RuntimeError("notification receiver is not running")
        host, port = self._transport.get_extra_info("sockname")[:2]
        return str(host), int(port)

    @property
    def stats(self) -> SnmpNotificationReceiverStats:
        return SnmpNotificationReceiverStats(
            datagrams_received=self._datagrams_received,
            accepted=self._accepted,
            traps=self._traps,
            informs=self._informs,
            responses_sent=self._responses_sent,
            response_failures=self._response_failures,
            duplicates=self._duplicates,
            auth_failures=self._auth_failures,
            engine_failures=self._engine_failures,
            policy_failures=self._policy_failures,
            malformed=self._malformed,
        )

    async def receive(self, *, timeout_seconds: float = 1.0) -> SnmpNotificationReceipt:
        if timeout_seconds <= 0:
            raise ValueError("notification receive timeout must be positive")
        return await asyncio.wait_for(self._receipts.get(), timeout=timeout_seconds)

    async def close(self) -> None:
        if self._transport is None:
            return
        self._transport.close()
        await self._closed.wait()
        self._transport = None

    def _datagram_received(
        self,
        raw: bytes,
        address: tuple[str, int],
        transport: asyncio.DatagramTransport,
    ) -> None:
        self._datagrams_received += 1
        received_at_ns = self._clock_ns()
        source_host, source_port = str(address[0]), int(address[1])
        version = "unknown"
        kind: str | None = None
        request_id: int | None = None
        raw_pdu = bytes(raw)
        message: SnmpMessage | SnmpV1Trap | SnmpV3Message | None = None
        error: SnmpNotificationError | None = None
        try:
            version_number = peek_snmp_version(raw)
            if version_number in {int(SnmpVersion.V1), int(SnmpVersion.V2C)}:
                version = "v1" if version_number == int(SnmpVersion.V1) else "v2c"
                self._validate_legacy(version, source_host)
                raw_pdu = extract_community_pdu(raw)
                if version == "v1":
                    trap = decode_v1_trap(raw)
                    self._validate_community(trap.community)
                    message = trap
                    kind = "trap"
                else:
                    legacy = decode_message(raw)
                    self._validate_community(legacy.community)
                    if legacy.pdu_type not in {
                        SnmpPduType.TRAP_V2,
                        SnmpPduType.INFORM_REQUEST,
                    }:
                        raise SnmpNotificationError(
                            "SNMP_NOTIFICATION_PDU_INVALID",
                            "receiver accepts only Trap or Inform PDUs",
                        )
                    message = legacy
                    kind = "trap" if legacy.pdu_type is SnmpPduType.TRAP_V2 else "inform"
                    request_id = legacy.request_id
            elif version_number == 3:
                version = "v3"
                envelope = _parse_v3_envelope(raw, SnmpCodecLimits())
                raw_pdu = _tlv(envelope[10], envelope[11])
                message, raw_pdu = self._decode_v3(raw)
                if message.pdu.pdu_type not in {
                    SnmpPduType.TRAP_V2,
                    SnmpPduType.INFORM_REQUEST,
                }:
                    raise SnmpNotificationError(
                        "SNMP_NOTIFICATION_PDU_INVALID",
                        "receiver accepts only Trap or Inform PDUs",
                    )
                kind = "trap" if message.pdu.pdu_type is SnmpPduType.TRAP_V2 else "inform"
                request_id = message.pdu.request_id
                self._validate_engine(message, kind)
            else:
                raise SnmpNotificationError(
                    "SNMP_NOTIFICATION_VERSION_UNSUPPORTED",
                    "notification version is unsupported",
                )
            self._check_source_rate(source_host, received_at_ns)
        except SnmpNotificationPolicyError as cause:
            self._policy_failures += 1
            error = SnmpNotificationError(cause.code, str(cause))
        except SnmpV3Error as cause:
            self._auth_failures += 1
            error = SnmpNotificationError(
                "SNMP_NOTIFICATION_AUTH_FAILED",
                "SNMPv3 notification authentication failed",
                cause_code=cause.code,
            )
        except SnmpCodecError as cause:
            self._malformed += 1
            error = SnmpNotificationError(
                "SNMP_NOTIFICATION_MALFORMED",
                "SNMP notification BER/PDU is malformed",
                cause_code=cause.code,
            )
        except SnmpNotificationError as cause:
            if cause.code == "SNMP_NOTIFICATION_AUTH_FAILED":
                self._auth_failures += 1
            elif cause.code.startswith("SNMP_NOTIFICATION_ENGINE"):
                self._engine_failures += 1
            error = cause

        duplicate_key = (source_host, hashlib.sha256(raw).hexdigest())
        duplicate = duplicate_key in self._seen
        if error is None:
            if duplicate:
                self._duplicates += 1
            else:
                self._seen.add(duplicate_key)
            self._accepted += 1
            if kind == "trap":
                self._traps += 1
            elif kind == "inform":
                self._informs += 1

        response_sent = False
        response_sent_at_ns: int | None = None
        if error is None and kind == "inform" and message is not None:
            if self._fail_inform_responses:
                self._fail_inform_responses -= 1
                self._response_failures += 1
                error = SnmpNotificationError(
                    "SNMP_NOTIFICATION_RESPONSE_SEND_FAILED",
                    "Inform Response-PDU could not be sent",
                )
            elif self._drop_inform_responses:
                self._drop_inform_responses -= 1
            else:
                response = self._inform_response(version, message)
                try:
                    transport.sendto(response, address)
                except OSError:
                    self._response_failures += 1
                    error = SnmpNotificationError(
                        "SNMP_NOTIFICATION_RESPONSE_SEND_FAILED",
                        "Inform Response-PDU could not be sent",
                    )
                else:
                    response_sent = True
                    response_sent_at_ns = self._clock_ns()
                    self._responses_sent += 1
        observation = self._record_receive(
            version=version,
            kind=kind,
            request_id=request_id,
            source_host=source_host,
            source_port=source_port,
            duplicate=duplicate,
            raw_pdu=raw_pdu,
            received_at_ns=received_at_ns,
            response_sent=response_sent,
            response_sent_at_ns=response_sent_at_ns,
            error=error,
            message=message,
        )
        receipt = SnmpNotificationReceipt(
            version=version,
            kind=kind,
            request_id=request_id,
            source_host=source_host,
            source_port=source_port,
            duplicate=duplicate,
            acknowledgement_applicable=kind == "inform",
            response_sent=response_sent,
            processing_delay_ns=(
                None
                if response_sent_at_ns is None
                else max(0, response_sent_at_ns - received_at_ns)
            ),
            error_code=error.code if error is not None else None,
            raw_pdu_sha256=hashlib.sha256(raw_pdu).hexdigest(),
            observation=observation,
        )
        self._receipts.put_nowait(receipt)

    def _decode_v3(self, raw: bytes) -> tuple[SnmpV3Message, bytes]:
        if self._v3_profile is None:
            raise SnmpNotificationError(
                "SNMP_NOTIFICATION_V3_PROFILE_REQUIRED",
                "SNMPv3 notification profile is not configured",
            )
        envelope = _parse_v3_envelope(raw, SnmpCodecLimits())
        engine_id = envelope[3]
        user_name = envelope[6]
        if user_name != self._v3_profile.credentials.user_name:
            raise SnmpV3Error("SNMP_USM_UNKNOWN_USER", "SNMPv3 user is not configured")
        keys = self._v3_profile.keys_for(engine_id)
        message = decode_v3_message(raw, keys=keys)
        if not message.authenticated or not message.encrypted:
            raise SnmpV3Error(
                "SNMP_USM_SECURITY_LEVEL_INVALID",
                "SNMPv3 notifications require authPriv",
            )
        return message, message.raw_pdu

    def _validate_engine(self, message: SnmpV3Message, kind: str) -> None:
        assert self._v3_profile is not None
        if kind == "inform":
            expected = self._v3_profile.engine
            if (
                message.engine_id != expected.engine_id
                or message.engine_boots != expected.engine_boots
                or abs(message.engine_time - expected.engine_time) > 150
            ):
                raise SnmpNotificationError(
                    "SNMP_NOTIFICATION_ENGINE_STATE_INVALID",
                    "SNMPv3 Inform does not match receiver engine state",
                )
            return
        previous = self._engine_states.get(message.engine_id)
        current = (message.engine_boots, message.engine_time)
        if previous is not None and (
            current[0] < previous[0]
            or (current[0] == previous[0] and current[1] + 150 < previous[1])
        ):
            raise SnmpNotificationError(
                "SNMP_NOTIFICATION_ENGINE_REPLAY",
                "SNMPv3 Trap engine state moved backwards",
            )
        if previous is None or current > previous:
            self._engine_states[message.engine_id] = current

    def _validate_legacy(self, version: str, address: str) -> None:
        assert self._secret_policy_id is not None
        validate_notification_legacy_policy(
            self._legacy_policy,
            self._legacy_public_key,
            direction="receiver",
            now_ns=self._clock_ns(),
            address=address,
            version=version,
            secret_policy_id=self._secret_policy_id,
        )

    def _validate_community(self, community: bytes) -> None:
        assert self._community is not None
        if not hmac.compare_digest(community, self._community.reveal_bytes()):
            raise SnmpNotificationError(
                "SNMP_NOTIFICATION_AUTH_FAILED",
                "SNMP notification authentication failed",
            )

    def _check_source_rate(self, source_host: str, now_ns: int) -> None:
        if self._legacy_policy is None:
            return
        timestamps = self._source_times.setdefault(source_host, deque())
        cutoff = now_ns - 1_000_000_000
        while timestamps and timestamps[0] <= cutoff:
            timestamps.popleft()
        if len(timestamps) >= max(1, int(self._legacy_policy.max_rate_per_second)):
            raise SnmpNotificationPolicyError(
                "SNMP_NOTIFICATION_RATE_NOT_ALLOWED",
                "notification source exceeded the signed rate limit",
            )
        if self._accepted >= self._legacy_policy.max_count:
            raise SnmpNotificationPolicyError(
                "SNMP_NOTIFICATION_COUNT_NOT_ALLOWED",
                "notification receiver exceeded the signed count limit",
            )
        timestamps.append(now_ns)

    def _inform_response(
        self,
        version: str,
        message: SnmpMessage | SnmpV1Trap | SnmpV3Message,
    ) -> bytes:
        if version == "v2c":
            assert isinstance(message, SnmpMessage)
            return encode_message(
                version=SnmpVersion.V2C,
                community=message.community,
                pdu_type=SnmpPduType.RESPONSE,
                request_id=message.request_id,
                varbinds=message.varbinds,
            )
        if version == "v3":
            assert isinstance(message, SnmpV3Message)
            assert self._v3_profile is not None
            engine = self._v3_profile.engine
            keys = self._v3_profile.keys_for(engine.engine_id)
            return encode_v3_message(
                message_id=message.message_id,
                max_size=self._v3_profile.max_size,
                reportable=False,
                engine=engine,
                user_name=self._v3_profile.credentials.user_name,
                keys=keys,
                salt=self._v3_profile.reserve_salt(engine.engine_id),
                context_engine_id=message.context_engine_id,
                context_name=message.context_name,
                pdu_type=SnmpPduType.RESPONSE,
                request_id=message.pdu.request_id,
                varbinds=message.pdu.varbinds,
            )
        raise SnmpNotificationError(
            "SNMP_NOTIFICATION_RESPONSE_UNSUPPORTED",
            "this notification cannot be acknowledged",
        )

    def _record_receive(
        self,
        *,
        version: str,
        kind: str | None,
        request_id: int | None,
        source_host: str,
        source_port: int,
        duplicate: bool,
        raw_pdu: bytes,
        received_at_ns: int,
        response_sent: bool,
        response_sent_at_ns: int | None,
        error: SnmpNotificationError | None,
        message: SnmpMessage | SnmpV1Trap | SnmpV3Message | None,
    ) -> BulkObservation:
        observation_id = self._observation_id_factory()
        payload: dict[str, object] = {
            "acknowledgement_applicable": kind == "inform",
            "delivery_guaranteed": False,
            "duplicate": duplicate,
            "error": (
                None if error is None else {"cause_code": error.cause_code, "code": error.code}
            ),
            "event_id": observation_id,
            "kind": kind,
            "operation": "notification_receive",
            "raw_pdu_base64": base64.b64encode(raw_pdu).decode(),
            "raw_pdu_sha256": hashlib.sha256(raw_pdu).hexdigest(),
            "received_at_ns": received_at_ns,
            "request_id": request_id,
            "response_sent": response_sent,
            "response_sent_at_ns": response_sent_at_ns,
            "source_host": source_host,
            "source_port": source_port,
            "varbinds": _message_varbind_payloads(message),
            "version": version,
        }
        if response_sent_at_ns is not None:
            payload["processing_delay_ns"] = max(0, response_sent_at_ns - received_at_ns)
        observation = BulkObservation(
            id=observation_id,
            project_id=self._project_id,
            protocol="snmp",
            schema_version=1,
            received_at_ns=received_at_ns,
            payload_json=canonical_json(payload),
        )
        try:
            self._store.append_observations((observation,))
        except RepositoryError as cause:
            raise SnmpNotificationError(
                "SNMP_NOTIFICATION_STORAGE_REJECTED",
                "notification observation could not be stored",
                cause_code=cause.code,
            ) from cause
        return observation

    def _connection_lost(self) -> None:
        self._closed.set()


class SnmpNotificationOriginator:
    def __init__(
        self,
        *,
        project_id: str,
        store: BulkObservationStore,
        community: SecretValue | None = None,
        secret_policy_id: str | None = None,
        legacy_policy: SnmpNotificationLegacyPolicy | None = None,
        legacy_public_key: Ed25519PublicKey | None = None,
        v3_profile: SnmpV3NotificationProfile | None = None,
        observation_id_factory: Callable[[], str] = new_uuid7,
        clock_ns: Callable[[], int] = time.time_ns,
    ) -> None:
        if not isinstance(project_id, str) or not project_id:
            raise ValueError("notification originator project_id is required")
        if not isinstance(store, BulkObservationStore):
            raise TypeError("notification originator store must implement BulkObservationStore")
        if community is not None and not isinstance(community, SecretValue):
            raise TypeError("notification community must be SecretValue")
        if community is not None and (
            not isinstance(secret_policy_id, str) or not secret_policy_id
        ):
            raise ValueError("legacy originator requires a secret policy ID")
        if v3_profile is not None and not isinstance(v3_profile, SnmpV3NotificationProfile):
            raise TypeError("v3_profile must be SnmpV3NotificationProfile")
        if not callable(observation_id_factory) or not callable(clock_ns):
            raise TypeError("notification originator factories must be callable")
        self._project_id = project_id
        self._store = store
        self._community = community
        self._secret_policy_id = secret_policy_id
        self._legacy_policy = legacy_policy
        self._legacy_public_key = legacy_public_key
        self._v3_profile = v3_profile
        self._observation_id_factory = observation_id_factory
        self._clock_ns = clock_ns

    async def send(
        self,
        plan: SnmpNotificationPlan,
    ) -> tuple[SnmpNotificationSendResult, ...]:
        if not isinstance(plan, SnmpNotificationPlan):
            raise TypeError("notification plan must be SnmpNotificationPlan")
        self._preflight(plan)
        loop = asyncio.get_running_loop()
        protocol = _NotificationClientProtocol()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: protocol,
            local_addr=("127.0.0.1", 0),
            remote_addr=(plan.target_host, plan.target_port),
        )
        generator = random.Random(plan.seed)
        results: list[SnmpNotificationSendResult] = []
        try:
            for sequence in range(plan.count):
                self._preflight(plan)
                request_id = None if plan.version == "v1" else generator.randrange(1, 0x7FFFFFFF)
                message_id = generator.randrange(1, 0x7FFFFFFF) if plan.version == "v3" else None
                request = self._build_request(
                    plan,
                    sequence=sequence,
                    request_id=request_id,
                    message_id=message_id,
                )
                result = await self._send_one(
                    transport,
                    protocol,
                    plan,
                    sequence=sequence,
                    request_id=request_id,
                    message_id=message_id,
                    request=request,
                )
                results.append(result)
                if sequence + 1 < plan.count:
                    await asyncio.sleep(1.0 / plan.rate_per_second)
        finally:
            transport.close()
        return tuple(results)

    def _preflight(self, plan: SnmpNotificationPlan) -> None:
        if plan.version in {"v1", "v2c"}:
            if self._community is None or self._secret_policy_id is None:
                raise SnmpNotificationError(
                    "SNMP_NOTIFICATION_LEGACY_PROFILE_REQUIRED",
                    "legacy notification originator profile is not configured",
                )
            try:
                validate_notification_legacy_policy(
                    self._legacy_policy,
                    self._legacy_public_key,
                    direction="originator",
                    now_ns=self._clock_ns(),
                    address=plan.target_host,
                    version=plan.version,
                    secret_policy_id=self._secret_policy_id,
                    requested_count=plan.count,
                    requested_rate_per_second=plan.rate_per_second,
                )
            except SnmpNotificationPolicyError as cause:
                raise SnmpNotificationError(cause.code, str(cause)) from cause
        elif self._v3_profile is None:
            raise SnmpNotificationError(
                "SNMP_NOTIFICATION_V3_PROFILE_REQUIRED",
                "SNMPv3 notification originator profile is not configured",
            )

    def _build_request(
        self,
        plan: SnmpNotificationPlan,
        *,
        sequence: int,
        request_id: int | None,
        message_id: int | None,
    ) -> bytes:
        timestamp = plan.uptime_ticks + sequence
        if plan.version == "v1":
            assert self._community is not None
            return encode_v1_trap(
                community=self._community.reveal_bytes(),
                enterprise_oid=plan.enterprise_oid,
                agent_address=plan.agent_address,
                generic_trap=plan.generic_trap,
                specific_trap=plan.specific_trap,
                timestamp_ticks=timestamp,
                varbinds=plan.varbinds,
            )
        assert request_id is not None
        varbinds = _notification_varbinds(plan, timestamp)
        pdu_type = SnmpPduType.TRAP_V2 if plan.kind == "trap" else SnmpPduType.INFORM_REQUEST
        if plan.version == "v2c":
            assert self._community is not None
            return encode_message(
                version=SnmpVersion.V2C,
                community=self._community.reveal_bytes(),
                pdu_type=pdu_type,
                request_id=request_id,
                varbinds=varbinds,
            )
        assert self._v3_profile is not None
        assert message_id is not None
        engine = self._v3_profile.engine
        keys = self._v3_profile.keys_for(engine.engine_id)
        return encode_v3_message(
            message_id=message_id,
            max_size=self._v3_profile.max_size,
            reportable=plan.kind == "inform",
            engine=engine,
            user_name=self._v3_profile.credentials.user_name,
            keys=keys,
            salt=self._v3_profile.reserve_salt(engine.engine_id),
            context_engine_id=engine.engine_id,
            context_name=self._v3_profile.context_name,
            pdu_type=pdu_type,
            request_id=request_id,
            varbinds=varbinds,
        )

    async def _send_one(
        self,
        transport: asyncio.DatagramTransport,
        protocol: _NotificationClientProtocol,
        plan: SnmpNotificationPlan,
        *,
        sequence: int,
        request_id: int | None,
        message_id: int | None,
        request: bytes,
    ) -> SnmpNotificationSendResult:
        attempts = 0
        acknowledged: bool | None = None if plan.kind == "trap" else False
        rtt_ns: int | None = None
        timed_out = False
        if plan.kind == "trap":
            transport.sendto(request)
            attempts = 1
            await asyncio.sleep(0)
        else:
            for attempt in range(plan.retry_count + 1):
                attempts = attempt + 1
                started_at_ns = self._clock_ns()
                transport.sendto(request)
                try:
                    await self._wait_for_response(
                        protocol,
                        plan,
                        request_id=request_id,
                        message_id=message_id,
                    )
                except TimeoutError:
                    if attempt == plan.retry_count:
                        timed_out = True
                        break
                else:
                    acknowledged = True
                    rtt_ns = max(0, self._clock_ns() - started_at_ns)
                    break
        observation = self._record_send(
            plan,
            sequence=sequence,
            request_id=request_id,
            attempts=attempts,
            acknowledged=acknowledged,
            rtt_ns=rtt_ns,
            timed_out=timed_out,
            request=request,
        )
        return SnmpNotificationSendResult(
            sequence=sequence,
            version=plan.version,
            kind=plan.kind,
            request_id=request_id,
            attempts=attempts,
            acknowledged=acknowledged,
            rtt_ns=rtt_ns,
            timed_out=timed_out,
            wire_sha256=hashlib.sha256(request).hexdigest(),
            observation=observation,
        )

    async def _wait_for_response(
        self,
        protocol: _NotificationClientProtocol,
        plan: SnmpNotificationPlan,
        *,
        request_id: int | None,
        message_id: int | None,
    ) -> None:
        deadline = asyncio.get_running_loop().time() + plan.timeout_seconds
        while True:
            remaining = deadline - asyncio.get_running_loop().time()
            if remaining <= 0:
                raise TimeoutError
            try:
                raw = await asyncio.wait_for(protocol.responses.get(), timeout=remaining)
            except TimeoutError:
                raise
            try:
                if plan.version == "v2c":
                    response = decode_message(raw)
                    assert self._community is not None
                    valid = (
                        response.version is SnmpVersion.V2C
                        and response.pdu_type is SnmpPduType.RESPONSE
                        and response.request_id == request_id
                        and hmac.compare_digest(
                            response.community,
                            self._community.reveal_bytes(),
                        )
                    )
                else:
                    assert self._v3_profile is not None
                    engine = self._v3_profile.engine
                    response_v3 = decode_v3_message(
                        raw,
                        keys=self._v3_profile.keys_for(engine.engine_id),
                    )
                    valid = (
                        response_v3.message_id == message_id
                        and response_v3.pdu.pdu_type is SnmpPduType.RESPONSE
                        and response_v3.pdu.request_id == request_id
                        and response_v3.authenticated
                        and response_v3.encrypted
                    )
            except (SnmpCodecError, SnmpV3Error):
                valid = False
            if valid:
                return

    def _record_send(
        self,
        plan: SnmpNotificationPlan,
        *,
        sequence: int,
        request_id: int | None,
        attempts: int,
        acknowledged: bool | None,
        rtt_ns: int | None,
        timed_out: bool,
        request: bytes,
    ) -> BulkObservation:
        observed_at_ns = self._clock_ns()
        observation_id = self._observation_id_factory()
        payload: dict[str, object] = {
            "acknowledged": acknowledged,
            "attempts": attempts,
            "delivery_guaranteed": acknowledged is True,
            "event_id": observation_id,
            "kind": plan.kind,
            "operation": "notification_send",
            "plan_hash": plan.plan_hash,
            "request_id": request_id,
            "seed": plan.seed,
            "sequence": sequence,
            "target_host": plan.target_host,
            "target_port": plan.target_port,
            "timed_out": timed_out,
            "version": plan.version,
            "wire_length": len(request),
            "wire_sha256": hashlib.sha256(request).hexdigest(),
        }
        if plan.kind == "inform":
            payload["rtt_ns"] = rtt_ns
        observation = BulkObservation(
            id=observation_id,
            project_id=self._project_id,
            protocol="snmp",
            schema_version=1,
            received_at_ns=observed_at_ns,
            payload_json=canonical_json(payload),
        )
        try:
            self._store.append_observations((observation,))
        except RepositoryError as cause:
            raise SnmpNotificationError(
                "SNMP_NOTIFICATION_STORAGE_REJECTED",
                "notification send observation could not be stored",
                cause_code=cause.code,
            ) from cause
        return observation


class _NotificationReceiverProtocol(asyncio.DatagramProtocol):
    def __init__(self, receiver: SnmpNotificationReceiver) -> None:
        self._receiver = receiver
        self._transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self._transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if self._transport is not None:
            self._receiver._datagram_received(bytes(data), addr, self._transport)

    def connection_lost(self, exc: Exception | None) -> None:
        del exc
        self._receiver._connection_lost()


class _NotificationClientProtocol(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.responses: asyncio.Queue[bytes] = asyncio.Queue()

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        del addr
        self.responses.put_nowait(bytes(data))


def _notification_varbinds(
    plan: SnmpNotificationPlan,
    timestamp_ticks: int,
) -> tuple[SnmpVarBind, ...]:
    mandatory = (
        SnmpVarBind(_SYS_UPTIME_OID, unsigned_value("TIME_TICKS", timestamp_ticks)),
        SnmpVarBind(_SNMP_TRAP_OID, oid_value(plan.notification_oid)),
    )
    if any(varbind.oid in {_SYS_UPTIME_OID, _SNMP_TRAP_OID} for varbind in plan.varbinds):
        raise SnmpNotificationError(
            "SNMP_NOTIFICATION_MANDATORY_VARBIND_CONFLICT",
            "notification plan cannot replace mandatory v2 Trap varbinds",
        )
    return mandatory + plan.varbinds


def _message_varbind_payloads(
    message: SnmpMessage | SnmpV1Trap | SnmpV3Message | None,
) -> list[dict[str, object]]:
    if message is None:
        return []
    if isinstance(message, SnmpV3Message):
        varbinds = message.pdu.varbinds
    else:
        varbinds = message.varbinds
    return [varbind.to_payload() for varbind in varbinds]


def _oid_text(oid: tuple[int, ...]) -> str:
    return ".".join(str(arc) for arc in oid)
