"""SNMPv3 authPriv read manager with discovery and durable privacy salts."""

from __future__ import annotations

import hashlib
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field

from netverify.storage import (
    BulkObservation,
    BulkObservationStore,
    RepositoryError,
    canonical_json,
    new_uuid7,
)

from .codec import SnmpPduType, SnmpVarBind, null_value, parse_oid
from .manager import (
    _ERROR_STATUS_CODES,
    SnmpManagerError,
    SnmpTransport,
    _is_descendant,
    _transport_name,
)
from .mib import CounterTracker, MibRegistry
from .v3 import (
    USM_AUTH_HMAC_SHA256_192_OID,
    USM_PRIV_AES128_OID,
    USM_STATS_DECRYPTION_ERRORS,
    USM_STATS_NOT_IN_TIME_WINDOWS,
    USM_STATS_UNKNOWN_ENGINE_IDS,
    USM_STATS_UNKNOWN_USER_NAMES,
    USM_STATS_UNSUPPORTED_SEC_LEVELS,
    USM_STATS_WRONG_DIGESTS,
    SnmpV3Error,
    SnmpV3Message,
    UsmCredentials,
    UsmEngineState,
    UsmLocalizedKeys,
    UsmSaltStore,
    decode_v3_message,
    derive_localized_keys,
    encode_v3_discovery,
    encode_v3_message,
    localized_key_id,
)


@dataclass(frozen=True, slots=True)
class SnmpV3Target:
    host: str
    port: int
    credentials: UsmCredentials = field(repr=False)
    timeout_seconds: float = 1.0
    max_size: int = 65507
    context_name: bytes = b""
    allow_non_loopback: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.allow_non_loopback, bool):
            raise TypeError("allow_non_loopback must be a boolean")
        if self.host != "127.0.0.1" and not self.allow_non_loopback:
            raise ValueError("E1 SNMPv3 manager is restricted to 127.0.0.1")
        if (
            isinstance(self.port, bool)
            or not isinstance(self.port, int)
            or not 1 <= self.port <= 65535
        ):
            raise ValueError("SNMPv3 target port must be from 1 through 65535")
        if not isinstance(self.credentials, UsmCredentials):
            raise TypeError("SNMPv3 credentials must be UsmCredentials")
        if (
            isinstance(self.timeout_seconds, bool)
            or not isinstance(self.timeout_seconds, int | float)
            or self.timeout_seconds <= 0
        ):
            raise ValueError("SNMPv3 timeout must be positive")
        if (
            isinstance(self.max_size, bool)
            or not isinstance(self.max_size, int)
            or not 484 <= self.max_size <= 65507
        ):
            raise ValueError("SNMPv3 max_size must be from 484 through 65507")
        if not isinstance(self.context_name, bytes) or len(self.context_name) > 32:
            raise ValueError("SNMPv3 context name must contain at most 32 bytes")


@dataclass(frozen=True, slots=True)
class SnmpV3Exchange:
    operation: str
    request_id: int
    message_id: int
    response: SnmpV3Message
    duration_ns: int
    observation: BulkObservation | None


_REPORT_CODES = {
    USM_STATS_UNSUPPORTED_SEC_LEVELS: "SNMP_USM_UNSUPPORTED_SECURITY_LEVEL",
    USM_STATS_NOT_IN_TIME_WINDOWS: "SNMP_USM_NOT_IN_TIME_WINDOW",
    USM_STATS_UNKNOWN_USER_NAMES: "SNMP_USM_UNKNOWN_USER",
    USM_STATS_UNKNOWN_ENGINE_IDS: "SNMP_USM_UNKNOWN_ENGINE_ID",
    USM_STATS_WRONG_DIGESTS: "SNMP_USM_WRONG_DIGEST",
    USM_STATS_DECRYPTION_ERRORS: "SNMP_USM_DECRYPTION_ERROR",
}


class SnmpV3Manager:
    def __init__(
        self,
        target: SnmpV3Target,
        transport: SnmpTransport,
        salt_store: UsmSaltStore,
        *,
        project_id: str | None = None,
        store: BulkObservationStore | None = None,
        request_id_factory: Callable[[], int] | None = None,
        message_id_factory: Callable[[], int] | None = None,
        observation_id_factory: Callable[[], str] = new_uuid7,
        clock_ns: Callable[[], int] = time.time_ns,
        mib_registry: MibRegistry | None = None,
        counter_tracker: CounterTracker | None = None,
    ) -> None:
        if not isinstance(target, SnmpV3Target):
            raise TypeError("target must be SnmpV3Target")
        if not isinstance(transport, SnmpTransport):
            raise TypeError("transport must implement SnmpTransport")
        if not isinstance(salt_store, UsmSaltStore):
            raise TypeError("salt_store must implement UsmSaltStore")
        if (project_id is None) != (store is None):
            raise ValueError("project_id and store must be supplied together")
        if project_id is not None and (not isinstance(project_id, str) or not project_id):
            raise ValueError("project_id must be non-empty")
        if store is not None and not isinstance(store, BulkObservationStore):
            raise TypeError("store must implement BulkObservationStore")
        for label, factory in (
            ("request ID", request_id_factory),
            ("message ID", message_id_factory),
        ):
            if factory is not None and not callable(factory):
                raise TypeError(f"{label} factory must be callable")
        if not callable(observation_id_factory) or not callable(clock_ns):
            raise TypeError("observation ID factory and clock must be callable")
        if mib_registry is not None and not isinstance(mib_registry, MibRegistry):
            raise TypeError("mib_registry must be MibRegistry")
        if counter_tracker is not None and not isinstance(counter_tracker, CounterTracker):
            raise TypeError("counter_tracker must be CounterTracker")
        self._target = target
        self._transport = transport
        self._salt_store = salt_store
        self._project_id = project_id
        self._store = store
        self._request_id_factory = request_id_factory
        self._message_id_factory = message_id_factory
        self._observation_id_factory = observation_id_factory
        self._clock_ns = clock_ns
        self._mib_registry = mib_registry
        self._counter_tracker = counter_tracker
        self._next_request_id = 1
        self._next_message_id = 1
        self._outstanding_requests: set[int] = set()
        self._outstanding_messages: set[int] = set()
        self._engine: UsmEngineState | None = None
        self._keys: UsmLocalizedKeys | None = None

    @property
    def target(self) -> SnmpV3Target:
        return self._target

    @property
    def engine(self) -> UsmEngineState | None:
        return self._engine

    @property
    def outstanding_request_ids(self) -> frozenset[int]:
        return frozenset(self._outstanding_requests)

    @property
    def outstanding_message_ids(self) -> frozenset[int]:
        return frozenset(self._outstanding_messages)

    def invalidate_engine(self) -> None:
        self._engine = None
        self._keys = None

    async def discover(self) -> UsmEngineState:
        request_id = self._allocate_id("request")
        message_id = self._allocate_id("message")
        request = encode_v3_discovery(
            message_id=message_id,
            request_id=request_id,
            varbinds=(),
            max_size=self._target.max_size,
        )
        started_at = self._clock_ns()
        response_raw: bytes | None = None
        response: SnmpV3Message | None = None
        self._outstanding_requests.add(request_id)
        self._outstanding_messages.add(message_id)
        try:
            response_raw = await self._send(request)
            try:
                response = decode_v3_message(response_raw)
            except SnmpV3Error as cause:
                raise SnmpManagerError(
                    "SNMP_V3_DISCOVERY_MALFORMED",
                    "SNMPv3 discovery response is malformed",
                    cause_code=cause.code,
                ) from cause
            if response.message_id != message_id:
                raise SnmpManagerError(
                    "SNMP_MESSAGE_ID_MISMATCH",
                    "SNMPv3 discovery message ID did not match",
                )
            if response.pdu.pdu_type is not SnmpPduType.REPORT:
                raise SnmpManagerError(
                    "SNMP_V3_DISCOVERY_REPORT_REQUIRED",
                    "SNMPv3 discovery requires a Report-PDU",
                )
            if (
                len(response.pdu.varbinds) != 1
                or response.pdu.varbinds[0].oid != USM_STATS_UNKNOWN_ENGINE_IDS
            ):
                raise SnmpManagerError(
                    "SNMP_V3_DISCOVERY_REPORT_INVALID",
                    "SNMPv3 discovery report did not identify unknown engine ID",
                )
            engine = UsmEngineState(
                response.engine_id,
                response.engine_boots,
                response.engine_time,
            )
            self._engine = engine
            self._keys = derive_localized_keys(self._target.credentials, engine.engine_id)
            self._record_observation(
                "DISCOVERY",
                request_id,
                message_id,
                request,
                response_raw,
                started_at,
                response,
                None,
            )
            return engine
        except SnmpManagerError as cause:
            if cause.code == "SNMP_STORAGE_REJECTED":
                raise
            self._record_observation(
                "DISCOVERY",
                request_id,
                message_id,
                request,
                response_raw,
                started_at,
                response,
                cause,
            )
            raise
        finally:
            self._outstanding_requests.discard(request_id)
            self._outstanding_messages.discard(message_id)

    async def get(self, oids: Sequence[str | tuple[int, ...]]) -> SnmpV3Exchange:
        return await self._exchange(
            "GET",
            SnmpPduType.GET_REQUEST,
            self._request_varbinds(oids),
        )

    async def get_next(self, oids: Sequence[str | tuple[int, ...]]) -> SnmpV3Exchange:
        return await self._exchange(
            "GETNEXT",
            SnmpPduType.GET_NEXT_REQUEST,
            self._request_varbinds(oids),
        )

    async def get_bulk(
        self,
        oids: Sequence[str | tuple[int, ...]],
        *,
        non_repeaters: int = 0,
        max_repetitions: int = 10,
    ) -> SnmpV3Exchange:
        for label, value in (
            ("non_repeaters", non_repeaters),
            ("max_repetitions", max_repetitions),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{label} must be a non-negative integer")
        if max_repetitions < 1:
            raise ValueError("max_repetitions must be positive")
        return await self._exchange(
            "GETBULK",
            SnmpPduType.GET_BULK_REQUEST,
            self._request_varbinds(oids),
            error_status=non_repeaters,
            error_index=max_repetitions,
        )

    async def _set_once(self, varbinds: tuple[SnmpVarBind, ...]) -> SnmpV3Exchange:
        if not isinstance(varbinds, tuple) or not varbinds:
            raise ValueError("SNMPv3 SET requires a non-empty varbind tuple")
        return await self._exchange(
            "SET",
            SnmpPduType.SET_REQUEST,
            varbinds,
        )

    async def walk(
        self,
        root_oid: str | tuple[int, ...],
        *,
        max_repetitions: int = 10,
        max_varbinds: int = 1000,
    ) -> tuple[SnmpVarBind, ...]:
        root = parse_oid(root_oid)
        if isinstance(max_varbinds, bool) or not isinstance(max_varbinds, int) or max_varbinds < 1:
            raise ValueError("max_varbinds must be a positive integer")
        cursor = root
        collected: list[SnmpVarBind] = []
        while len(collected) < max_varbinds:
            exchange = await self.get_bulk(
                (cursor,),
                max_repetitions=min(max_repetitions, max_varbinds - len(collected)),
            )
            progressed = False
            for varbind in exchange.response.pdu.varbinds:
                if varbind.value.exception == "END_OF_MIB_VIEW":
                    return tuple(collected)
                if varbind.value.exception is not None or not _is_descendant(varbind.oid, root):
                    return tuple(collected)
                if varbind.oid <= cursor:
                    raise SnmpManagerError(
                        "SNMP_WALK_NON_INCREASING_OID",
                        "SNMPv3 walk response did not advance lexicographically",
                    )
                collected.append(varbind)
                cursor = varbind.oid
                progressed = True
                if len(collected) >= max_varbinds:
                    break
            if not progressed:
                break
        return tuple(collected)

    async def _exchange(
        self,
        operation: str,
        pdu_type: SnmpPduType,
        varbinds: tuple[SnmpVarBind, ...],
        *,
        error_status: int = 0,
        error_index: int = 0,
    ) -> SnmpV3Exchange:
        if self._engine is None or self._keys is None:
            await self.discover()
        engine = self._engine
        keys = self._keys
        if engine is None or keys is None:
            raise SnmpManagerError("SNMP_USM_STATE_MISSING", "SNMPv3 discovery state is missing")
        request_id = self._allocate_id("request")
        message_id = self._allocate_id("message")
        salt = self._salt_store.reserve(localized_key_id(engine.engine_id, keys.privacy_key))
        request = encode_v3_message(
            message_id=message_id,
            max_size=self._target.max_size,
            reportable=True,
            engine=engine,
            user_name=self._target.credentials.user_name,
            keys=keys,
            salt=salt,
            context_engine_id=engine.engine_id,
            context_name=self._target.context_name,
            pdu_type=pdu_type,
            request_id=request_id,
            error_status=error_status,
            error_index=error_index,
            varbinds=varbinds,
        )
        started_at = self._clock_ns()
        response_raw: bytes | None = None
        response: SnmpV3Message | None = None
        self._outstanding_requests.add(request_id)
        self._outstanding_messages.add(message_id)
        try:
            response_raw = await self._send(request)
            try:
                response = decode_v3_message(response_raw, keys=keys)
            except SnmpV3Error as cause:
                raise SnmpManagerError(
                    "SNMP_V3_RESPONSE_INVALID",
                    "SNMPv3 response failed USM or BER validation",
                    cause_code=cause.code,
                ) from cause
            self._validate_response(response, request_id, message_id, engine)
            observation = self._record_observation(
                operation,
                request_id,
                message_id,
                request,
                response_raw,
                started_at,
                response,
                None,
            )
            return SnmpV3Exchange(
                operation,
                request_id,
                message_id,
                response,
                max(0, self._clock_ns() - started_at),
                observation,
            )
        except SnmpManagerError as cause:
            if cause.code == "SNMP_STORAGE_REJECTED":
                raise
            self._record_observation(
                operation,
                request_id,
                message_id,
                request,
                response_raw,
                started_at,
                response,
                cause,
            )
            raise
        finally:
            self._outstanding_requests.discard(request_id)
            self._outstanding_messages.discard(message_id)

    async def _send(self, request: bytes) -> bytes:
        try:
            return await self._transport.request(request, self._target)
        except TimeoutError as cause:
            raise SnmpManagerError("SNMP_TIMEOUT", "SNMPv3 request timed out") from cause
        except SnmpManagerError:
            raise
        except OSError as cause:
            raise SnmpManagerError(
                "SNMP_TRANSPORT_ERROR",
                f"SNMPv3 {_transport_name(self._transport).upper()} transport failed",
            ) from cause

    def _validate_response(
        self,
        response: SnmpV3Message,
        request_id: int,
        message_id: int,
        request_engine: UsmEngineState,
    ) -> None:
        if response.message_id != message_id:
            raise SnmpManagerError(
                "SNMP_MESSAGE_ID_MISMATCH",
                "SNMPv3 response message ID was not outstanding",
            )
        if response.pdu.pdu_type is SnmpPduType.REPORT:
            self._raise_report(response)
        if not response.authenticated or not response.encrypted:
            raise SnmpManagerError(
                "SNMP_USM_SECURITY_LEVEL_DOWNGRADE",
                "SNMPv3 response did not preserve authPriv",
            )
        if response.user_name != self._target.credentials.user_name:
            raise SnmpManagerError(
                "SNMP_USM_USER_MISMATCH",
                "SNMPv3 response user did not match",
            )
        if response.engine_id != request_engine.engine_id:
            self.invalidate_engine()
            raise SnmpManagerError(
                "SNMP_USM_ENGINE_ID_CHANGED",
                "SNMPv3 authoritative engine ID changed",
            )
        if response.engine_boots != request_engine.engine_boots:
            self.invalidate_engine()
            raise SnmpManagerError(
                "SNMP_USM_ENGINE_RESTARTED",
                "SNMPv3 authoritative engine boots changed",
            )
        if abs(response.engine_time - request_engine.engine_time) > 150:
            self.invalidate_engine()
            raise SnmpManagerError(
                "SNMP_USM_NOT_IN_TIME_WINDOW",
                "SNMPv3 authoritative engine time is outside the 150 second window",
            )
        if response.pdu.pdu_type is not SnmpPduType.RESPONSE:
            raise SnmpManagerError(
                "SNMP_RESPONSE_PDU_INVALID",
                "SNMPv3 response did not contain a Response-PDU",
            )
        if response.pdu.request_id != request_id:
            raise SnmpManagerError(
                "SNMP_REQUEST_ID_MISMATCH",
                "SNMPv3 response request ID was not outstanding",
            )
        if response.pdu.error_status:
            if response.pdu.error_index > len(response.pdu.varbinds):
                raise SnmpManagerError(
                    "SNMP_ERROR_INDEX_INVALID",
                    "SNMPv3 error-index is outside the varbind list",
                    error_status=response.pdu.error_status,
                    error_index=response.pdu.error_index,
                )
            raise SnmpManagerError(
                _ERROR_STATUS_CODES.get(response.pdu.error_status, "SNMP_AGENT_ERROR"),
                "SNMPv3 agent returned an error status",
                error_status=response.pdu.error_status,
                error_index=response.pdu.error_index,
            )
        if response.pdu.error_index:
            raise SnmpManagerError(
                "SNMP_ERROR_INDEX_INVALID",
                "successful SNMPv3 response must have zero error-index",
            )
        self._engine = UsmEngineState(
            response.engine_id,
            response.engine_boots,
            response.engine_time,
        )

    def _raise_report(self, response: SnmpV3Message) -> None:
        if len(response.pdu.varbinds) != 1:
            raise SnmpManagerError(
                "SNMP_USM_REPORT_INVALID",
                "SNMPv3 Report-PDU must contain one USM counter",
            )
        report_oid = response.pdu.varbinds[0].oid
        if report_oid in {
            USM_STATS_NOT_IN_TIME_WINDOWS,
            USM_STATS_UNKNOWN_ENGINE_IDS,
        }:
            self.invalidate_engine()
        raise SnmpManagerError(
            _REPORT_CODES.get(report_oid, "SNMP_USM_REPORT"),
            "SNMPv3 agent returned a USM report",
        )

    def _record_observation(
        self,
        operation: str,
        request_id: int,
        message_id: int,
        request: bytes,
        response_raw: bytes | None,
        started_at_ns: int,
        response: SnmpV3Message | None,
        error: SnmpManagerError | None,
    ) -> BulkObservation | None:
        if self._store is None or self._project_id is None:
            return None
        ended_at_ns = self._clock_ns()
        observation_id = self._observation_id_factory()
        payload = {
            "event_id": observation_id,
            "operation": operation,
            "version": "v3",
            "transport": _transport_name(self._transport),
            "target_host": self._target.host,
            "target_port": self._target.port,
            "request_id": request_id,
            "message_id": message_id,
            "started_at_ns": started_at_ns,
            "ended_at_ns": ended_at_ns,
            "duration_ns": max(0, ended_at_ns - started_at_ns),
            "request_wire_sha256": hashlib.sha256(request).hexdigest(),
            "request_wire_length": len(request),
            "response_wire_sha256": (
                hashlib.sha256(response_raw).hexdigest() if response_raw is not None else None
            ),
            "response_wire_length": len(response_raw) if response_raw is not None else None,
            "security": {
                "level": (
                    "authPriv"
                    if response is not None and response.authenticated and response.encrypted
                    else (
                        "authNoPriv"
                        if response is not None and response.authenticated
                        else "noAuthNoPriv"
                    )
                ),
                "auth_protocol_oid": ".".join(map(str, USM_AUTH_HMAC_SHA256_192_OID)),
                "privacy_protocol_oid": ".".join(map(str, USM_PRIV_AES128_OID)),
                "authentication_parameters_length": (
                    len(response.authentication_parameters) if response is not None else None
                ),
                "privacy_parameters_length": (
                    len(response.privacy_parameters) if response is not None else None
                ),
                "engine_id_sha256": (
                    hashlib.sha256(response.engine_id).hexdigest()
                    if response is not None and response.engine_id
                    else None
                ),
                "engine_boots": response.engine_boots if response is not None else None,
                "engine_time": response.engine_time if response is not None else None,
            },
            "outcome": "ok" if error is None else "error",
            "error": (
                None
                if error is None
                else {
                    "code": error.code,
                    "cause_code": error.cause_code,
                    "error_status": error.error_status,
                    "error_index": error.error_index,
                }
            ),
            "varbinds": (
                self._varbind_payloads(response.pdu.varbinds) if response is not None else []
            ),
        }
        observation = BulkObservation(
            id=observation_id,
            project_id=self._project_id,
            protocol="snmp",
            schema_version=1,
            received_at_ns=ended_at_ns,
            payload_json=canonical_json(payload),
        )
        try:
            self._store.append_observations((observation,))
        except RepositoryError as cause:
            raise SnmpManagerError(
                "SNMP_STORAGE_REJECTED",
                "SNMPv3 observation could not be stored",
                cause_code=cause.code,
            ) from cause
        return observation

    def _varbind_payloads(
        self,
        varbinds: tuple[SnmpVarBind, ...],
    ) -> list[dict[str, object]]:
        if self._mib_registry is None and self._counter_tracker is None:
            return [varbind.to_payload() for varbind in varbinds]
        registry = self._mib_registry or MibRegistry()
        scope = f"{self._target.host}:{self._target.port}:v3"
        return [
            registry.enrich_varbind(
                varbind,
                counter_tracker=self._counter_tracker,
                counter_scope=scope,
            )
            for varbind in varbinds
        ]

    def _allocate_id(self, kind: str) -> int:
        if kind == "request":
            factory = self._request_id_factory
            outstanding = self._outstanding_requests
            next_value = self._next_request_id
        else:
            factory = self._message_id_factory
            outstanding = self._outstanding_messages
            next_value = self._next_message_id
        for _ in range(1024):
            if factory is None:
                candidate = next_value
                next_value = 1 if candidate >= 0x7FFFFFFF else candidate + 1
                if kind == "request":
                    self._next_request_id = next_value
                else:
                    self._next_message_id = next_value
            else:
                candidate = factory()
            if (
                isinstance(candidate, bool)
                or not isinstance(candidate, int)
                or not 0 <= candidate <= 0x7FFFFFFF
            ):
                raise SnmpManagerError(
                    "SNMP_REQUEST_ID_INVALID" if kind == "request" else "SNMP_MESSAGE_ID_INVALID",
                    f"SNMPv3 {kind} ID factory returned an invalid value",
                )
            if candidate not in outstanding:
                return candidate
        raise SnmpManagerError(
            "SNMP_ID_EXHAUSTED",
            f"could not allocate a unique SNMPv3 {kind} ID",
        )

    @staticmethod
    def _request_varbinds(
        oids: Sequence[str | tuple[int, ...]],
    ) -> tuple[SnmpVarBind, ...]:
        if isinstance(oids, str | bytes) or not isinstance(oids, Sequence) or not oids:
            raise ValueError("SNMPv3 request requires at least one OID")
        return tuple(SnmpVarBind(parse_oid(oid), null_value()) for oid in oids)
