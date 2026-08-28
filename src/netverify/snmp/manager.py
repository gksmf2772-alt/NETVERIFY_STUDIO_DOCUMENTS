"""Loopback UDP SNMP v1/v2c GET, GETNEXT, GETBULK and WALK manager."""

from __future__ import annotations

import asyncio
import hashlib
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable

from netverify.storage import (
    BulkObservation,
    BulkObservationStore,
    RepositoryError,
    canonical_json,
    new_uuid7,
)

from .codec import (
    SnmpCodecError,
    SnmpMessage,
    SnmpPduType,
    SnmpVarBind,
    SnmpVersion,
    decode_message,
    encode_message,
    null_value,
    parse_oid,
)
from .mib import CounterTracker, MibRegistry


class SnmpManagerError(RuntimeError):
    """Stable manager failure without community or packet disclosure."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        error_status: int | None = None,
        error_index: int | None = None,
        cause_code: str | None = None,
    ) -> None:
        self.code = code
        self.error_status = error_status
        self.error_index = error_index
        self.cause_code = cause_code
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class SnmpTarget:
    host: str
    port: int
    version: SnmpVersion
    community: bytes = field(repr=False)
    timeout_seconds: float = 1.0
    allow_non_loopback: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.allow_non_loopback, bool):
            raise TypeError("allow_non_loopback must be a boolean")
        if self.host != "127.0.0.1" and not self.allow_non_loopback:
            raise ValueError("E1 SNMP UDP manager is restricted to 127.0.0.1")
        if (
            isinstance(self.port, bool)
            or not isinstance(self.port, int)
            or not 1 <= self.port <= 65535
        ):
            raise ValueError("SNMP target port must be from 1 through 65535")
        if not isinstance(self.version, SnmpVersion):
            raise TypeError("SNMP target version must be SnmpVersion")
        if not isinstance(self.community, bytes) or not self.community or len(self.community) > 255:
            raise ValueError("SNMP community must contain 1 through 255 bytes")
        if (
            isinstance(self.timeout_seconds, bool)
            or not isinstance(self.timeout_seconds, int | float)
            or self.timeout_seconds <= 0
        ):
            raise ValueError("SNMP timeout must be positive")


@runtime_checkable
class SnmpUdpEndpoint(Protocol):
    @property
    def host(self) -> str: ...

    @property
    def port(self) -> int: ...

    @property
    def timeout_seconds(self) -> float: ...


@runtime_checkable
class SnmpTransport(Protocol):
    async def request(self, payload: bytes, target: SnmpUdpEndpoint) -> bytes: ...


class UdpSnmpTransport:
    """One connected UDP socket per request with bounded response size."""

    transport_name = "udp"

    def __init__(self, *, max_response_bytes: int = 65507) -> None:
        if (
            isinstance(max_response_bytes, bool)
            or not isinstance(max_response_bytes, int)
            or not 1 <= max_response_bytes <= 65507
        ):
            raise ValueError("max_response_bytes must be from 1 through 65507")
        self._max_response_bytes = max_response_bytes

    async def request(self, payload: bytes, target: SnmpUdpEndpoint) -> bytes:
        if not isinstance(payload, bytes) or not payload:
            raise TypeError("SNMP request payload must be non-empty bytes")
        if not isinstance(target, SnmpUdpEndpoint):
            raise TypeError("target must implement SnmpUdpEndpoint")
        loop = asyncio.get_running_loop()
        response: asyncio.Future[bytes] = loop.create_future()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _ResponseProtocol(response, self._max_response_bytes),
            remote_addr=(target.host, target.port),
        )
        try:
            transport.sendto(payload)
            return await asyncio.wait_for(response, timeout=target.timeout_seconds)
        finally:
            transport.close()


class _ResponseProtocol(asyncio.DatagramProtocol):
    def __init__(self, response: asyncio.Future[bytes], max_response_bytes: int) -> None:
        self._response = response
        self._max_response_bytes = max_response_bytes

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        del addr
        if self._response.done():
            return
        if len(data) > self._max_response_bytes:
            self._response.set_exception(
                SnmpManagerError(
                    "SNMP_RESPONSE_SIZE_LIMIT",
                    "SNMP response exceeds the configured size limit",
                )
            )
            return
        self._response.set_result(bytes(data))

    def error_received(self, exc: Exception) -> None:
        if not self._response.done():
            self._response.set_exception(exc)

    def connection_lost(self, exc: Exception | None) -> None:
        if exc is not None and not self._response.done():
            self._response.set_exception(exc)


@dataclass(frozen=True, slots=True)
class SnmpExchange:
    operation: str
    request_id: int
    response: SnmpMessage
    duration_ns: int
    observation: BulkObservation | None


_ERROR_STATUS_CODES = {
    1: "SNMP_AGENT_TOO_BIG",
    2: "SNMP_AGENT_NO_SUCH_NAME",
    3: "SNMP_AGENT_BAD_VALUE",
    4: "SNMP_AGENT_READ_ONLY",
    5: "SNMP_AGENT_GENERAL_ERROR",
    6: "SNMP_AGENT_NO_ACCESS",
    7: "SNMP_AGENT_WRONG_TYPE",
    8: "SNMP_AGENT_WRONG_LENGTH",
    9: "SNMP_AGENT_WRONG_ENCODING",
    10: "SNMP_AGENT_WRONG_VALUE",
    11: "SNMP_AGENT_NO_CREATION",
    12: "SNMP_AGENT_INCONSISTENT_VALUE",
    13: "SNMP_AGENT_RESOURCE_UNAVAILABLE",
    14: "SNMP_AGENT_COMMIT_FAILED",
    15: "SNMP_AGENT_UNDO_FAILED",
    16: "SNMP_AGENT_AUTHORIZATION_ERROR",
    17: "SNMP_AGENT_NOT_WRITABLE",
    18: "SNMP_AGENT_INCONSISTENT_NAME",
}


class SnmpManager:
    def __init__(
        self,
        target: SnmpTarget,
        transport: SnmpTransport,
        *,
        project_id: str | None = None,
        store: BulkObservationStore | None = None,
        request_id_factory: Callable[[], int] | None = None,
        observation_id_factory: Callable[[], str] = new_uuid7,
        clock_ns: Callable[[], int] = time.time_ns,
        mib_registry: MibRegistry | None = None,
        counter_tracker: CounterTracker | None = None,
    ) -> None:
        if not isinstance(target, SnmpTarget):
            raise TypeError("target must be SnmpTarget")
        if not isinstance(transport, SnmpTransport):
            raise TypeError("transport must implement SnmpTransport")
        if (project_id is None) != (store is None):
            raise ValueError("project_id and store must be supplied together")
        if project_id is not None and (not isinstance(project_id, str) or not project_id):
            raise ValueError("project_id must be non-empty")
        if store is not None and not isinstance(store, BulkObservationStore):
            raise TypeError("store must implement BulkObservationStore")
        if request_id_factory is not None and not callable(request_id_factory):
            raise TypeError("request_id_factory must be callable")
        if not callable(observation_id_factory) or not callable(clock_ns):
            raise TypeError("observation_id_factory and clock_ns must be callable")
        if mib_registry is not None and not isinstance(mib_registry, MibRegistry):
            raise TypeError("mib_registry must be MibRegistry")
        if counter_tracker is not None and not isinstance(counter_tracker, CounterTracker):
            raise TypeError("counter_tracker must be CounterTracker")
        self._target = target
        self._transport = transport
        self._project_id = project_id
        self._store = store
        self._request_id_factory = request_id_factory
        self._observation_id_factory = observation_id_factory
        self._clock_ns = clock_ns
        self._mib_registry = mib_registry
        self._counter_tracker = counter_tracker
        self._next_request_id = 1
        self._outstanding: set[int] = set()

    @property
    def target(self) -> SnmpTarget:
        return self._target

    @property
    def outstanding_request_ids(self) -> frozenset[int]:
        return frozenset(self._outstanding)

    async def get(self, oids: Sequence[str | tuple[int, ...]]) -> SnmpExchange:
        return await self._exchange(
            "GET",
            SnmpPduType.GET_REQUEST,
            self._request_varbinds(oids),
        )

    async def get_next(self, oids: Sequence[str | tuple[int, ...]]) -> SnmpExchange:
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
    ) -> SnmpExchange:
        if self._target.version is SnmpVersion.V1:
            raise SnmpManagerError(
                "SNMP_V1_GETBULK_FORBIDDEN",
                "SNMP v1 cannot send GETBULK",
            )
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

    async def _set_once(self, varbinds: tuple[SnmpVarBind, ...]) -> SnmpExchange:
        if not isinstance(varbinds, tuple) or not varbinds:
            raise ValueError("SNMP SET requires a non-empty varbind tuple")
        return await self._exchange(
            "SET",
            SnmpPduType.SET_REQUEST,
            varbinds,
        )

    async def walk(
        self,
        root_oid: str | tuple[int, ...],
        *,
        use_bulk: bool = True,
        max_repetitions: int = 10,
        max_varbinds: int = 1000,
    ) -> tuple[SnmpVarBind, ...]:
        root = parse_oid(root_oid)
        if isinstance(max_varbinds, bool) or not isinstance(max_varbinds, int) or max_varbinds < 1:
            raise ValueError("max_varbinds must be a positive integer")
        bulk = use_bulk and self._target.version is SnmpVersion.V2C
        cursor = root
        collected: list[SnmpVarBind] = []
        while len(collected) < max_varbinds:
            try:
                if bulk:
                    exchange = await self.get_bulk(
                        (cursor,),
                        max_repetitions=min(max_repetitions, max_varbinds - len(collected)),
                    )
                else:
                    exchange = await self.get_next((cursor,))
            except SnmpManagerError as cause:
                if (
                    self._target.version is SnmpVersion.V1
                    and cause.code == "SNMP_AGENT_NO_SUCH_NAME"
                ):
                    break
                raise
            progressed = False
            for varbind in exchange.response.varbinds:
                if varbind.value.exception == "END_OF_MIB_VIEW":
                    return tuple(collected)
                if varbind.value.exception is not None or not _is_descendant(varbind.oid, root):
                    return tuple(collected)
                if varbind.oid <= cursor:
                    raise SnmpManagerError(
                        "SNMP_WALK_NON_INCREASING_OID",
                        "SNMP walk response did not advance lexicographically",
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
    ) -> SnmpExchange:
        request_id = self._allocate_request_id()
        request = encode_message(
            version=self._target.version,
            community=self._target.community,
            pdu_type=pdu_type,
            request_id=request_id,
            error_status=error_status,
            error_index=error_index,
            varbinds=varbinds,
        )
        started_at = self._clock_ns()
        response_raw: bytes | None = None
        response: SnmpMessage | None = None
        self._outstanding.add(request_id)
        try:
            try:
                response_raw = await self._transport.request(request, self._target)
            except TimeoutError as cause:
                error = SnmpManagerError("SNMP_TIMEOUT", "SNMP request timed out")
                self._record_observation(
                    operation,
                    request_id,
                    request,
                    None,
                    started_at,
                    error,
                )
                raise error from cause
            except SnmpManagerError as cause:
                self._record_observation(
                    operation,
                    request_id,
                    request,
                    None,
                    started_at,
                    cause,
                )
                raise
            except OSError as cause:
                error = SnmpManagerError(
                    "SNMP_TRANSPORT_ERROR",
                    f"SNMP {_transport_name(self._transport).upper()} transport failed",
                )
                self._record_observation(
                    operation,
                    request_id,
                    request,
                    None,
                    started_at,
                    error,
                )
                raise error from cause
            try:
                response = decode_message(response_raw)
                self._validate_response(response, request_id)
            except SnmpCodecError as cause:
                error = SnmpManagerError(
                    "SNMP_RESPONSE_MALFORMED",
                    "SNMP response BER/PDU is malformed",
                    cause_code=cause.code,
                )
                self._record_observation(
                    operation,
                    request_id,
                    request,
                    response_raw,
                    started_at,
                    error,
                )
                raise error from cause
            except SnmpManagerError as cause:
                self._record_observation(
                    operation,
                    request_id,
                    request,
                    response_raw,
                    started_at,
                    cause,
                    response=response,
                )
                raise
            observation = self._record_observation(
                operation,
                request_id,
                request,
                response_raw,
                started_at,
                None,
                response=response,
            )
            return SnmpExchange(
                operation=operation,
                request_id=request_id,
                response=response,
                duration_ns=max(0, self._clock_ns() - started_at),
                observation=observation,
            )
        finally:
            self._outstanding.discard(request_id)

    def _validate_response(self, response: SnmpMessage, request_id: int) -> None:
        if response.pdu_type is not SnmpPduType.RESPONSE:
            raise SnmpManagerError(
                "SNMP_RESPONSE_PDU_INVALID",
                "SNMP response did not contain a Response-PDU",
            )
        if response.version is not self._target.version:
            raise SnmpManagerError(
                "SNMP_RESPONSE_VERSION_MISMATCH",
                "SNMP response version did not match the request",
            )
        if response.community != self._target.community:
            raise SnmpManagerError(
                "SNMP_RESPONSE_COMMUNITY_MISMATCH",
                "SNMP response community did not match the request",
            )
        if response.request_id != request_id:
            raise SnmpManagerError(
                "SNMP_REQUEST_ID_MISMATCH",
                "SNMP response request ID was not outstanding",
            )
        if response.error_status:
            if response.error_index > len(response.varbinds):
                raise SnmpManagerError(
                    "SNMP_ERROR_INDEX_INVALID",
                    "SNMP error-index is outside the varbind list",
                    error_status=response.error_status,
                    error_index=response.error_index,
                )
            raise SnmpManagerError(
                _ERROR_STATUS_CODES.get(response.error_status, "SNMP_AGENT_ERROR"),
                "SNMP agent returned an error status",
                error_status=response.error_status,
                error_index=response.error_index,
            )
        if response.error_index:
            raise SnmpManagerError(
                "SNMP_ERROR_INDEX_INVALID",
                "successful SNMP response must have zero error-index",
                error_status=response.error_status,
                error_index=response.error_index,
            )

    def _record_observation(
        self,
        operation: str,
        request_id: int,
        request: bytes,
        response_raw: bytes | None,
        started_at_ns: int,
        error: SnmpManagerError | None,
        *,
        response: SnmpMessage | None = None,
    ) -> BulkObservation | None:
        if self._store is None or self._project_id is None:
            return None
        ended_at_ns = self._clock_ns()
        observation_id = self._observation_id_factory()
        payload = {
            "event_id": observation_id,
            "operation": operation,
            "version": "v1" if self._target.version is SnmpVersion.V1 else "v2c",
            "transport": _transport_name(self._transport),
            "target_host": self._target.host,
            "target_port": self._target.port,
            "request_id": request_id,
            "started_at_ns": started_at_ns,
            "ended_at_ns": ended_at_ns,
            "duration_ns": max(0, ended_at_ns - started_at_ns),
            "request_wire_sha256": hashlib.sha256(request).hexdigest(),
            "request_wire_length": len(request),
            "response_wire_sha256": (
                hashlib.sha256(response_raw).hexdigest() if response_raw is not None else None
            ),
            "response_wire_length": len(response_raw) if response_raw is not None else None,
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
            "varbinds": (self._varbind_payloads(response.varbinds) if response is not None else []),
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
                "SNMP observation could not be stored",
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
        scope = (
            f"{self._target.host}:{self._target.port}:"
            f"{'v1' if self._target.version is SnmpVersion.V1 else 'v2c'}"
        )
        return [
            registry.enrich_varbind(
                varbind,
                counter_tracker=self._counter_tracker,
                counter_scope=scope,
            )
            for varbind in varbinds
        ]

    def _allocate_request_id(self) -> int:
        for _ in range(1024):
            if self._request_id_factory is None:
                candidate = self._next_request_id
                self._next_request_id = 1 if candidate >= 0x7FFFFFFF else candidate + 1
            else:
                candidate = self._request_id_factory()
            if (
                isinstance(candidate, bool)
                or not isinstance(candidate, int)
                or not 0 <= candidate <= 0x7FFFFFFF
            ):
                raise SnmpManagerError(
                    "SNMP_REQUEST_ID_INVALID",
                    "request ID factory returned an invalid value",
                )
            if candidate not in self._outstanding:
                return candidate
        raise SnmpManagerError(
            "SNMP_REQUEST_ID_EXHAUSTED",
            "could not allocate a unique outstanding request ID",
        )

    @staticmethod
    def _request_varbinds(
        oids: Sequence[str | tuple[int, ...]],
    ) -> tuple[SnmpVarBind, ...]:
        if isinstance(oids, str | bytes) or not isinstance(oids, Sequence) or not oids:
            raise ValueError("SNMP request requires at least one OID")
        return tuple(SnmpVarBind(parse_oid(oid), null_value()) for oid in oids)


def _is_descendant(oid: tuple[int, ...], root: tuple[int, ...]) -> bool:
    return len(oid) > len(root) and oid[: len(root)] == root


def _transport_name(transport: SnmpTransport) -> str:
    name = getattr(transport, "transport_name", "udp")
    return name if name in {"tcp", "udp"} else "custom"
