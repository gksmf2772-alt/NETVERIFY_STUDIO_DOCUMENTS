"""Deterministic loopback SNMPv3 USM authPriv agent for verification."""

from __future__ import annotations

import asyncio
import ipaddress
import hashlib
import math
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from .codec import (
    SnmpCodecLimits,
    SnmpPduType,
    SnmpValue,
    SnmpVarBind,
    exception_value,
    parse_oid,
    unsigned_value,
)
from .v3 import (
    USM_STATS_DECRYPTION_ERRORS,
    USM_STATS_NOT_IN_TIME_WINDOWS,
    USM_STATS_UNKNOWN_ENGINE_IDS,
    USM_STATS_UNKNOWN_USER_NAMES,
    USM_STATS_WRONG_DIGESTS,
    SnmpV3Error,
    SqliteUsmSaltStore,
    UsmCredentials,
    UsmEngineState,
    _parse_v3_envelope,
    decode_v3_message,
    derive_localized_keys,
    encode_v3_authenticated_report,
    encode_v3_message,
    encode_v3_report,
    localized_key_id,
)
from .v3_agent_state import SnmpVacmPolicy, SqliteSnmpV3EngineStore


@dataclass(frozen=True, slots=True)
class SnmpV3MockAgentStats:
    datagrams_received: int
    responses_sent: int
    discovery_reports: int
    auth_failures: int
    time_window_reports: int
    malformed_requests: int
    set_requests: int
    access_denials: int
    replay_rejections: int


@dataclass(frozen=True, slots=True)
class SnmpV3MockAgentEvidence:
    engine_id_hex: str
    engine_boots: int
    engine_time: int
    persistent_engine_state: bool
    engine_generation: int | None
    previous_engine_boots: int | None
    previous_engine_time: int | None
    localized_key_id: str
    vacm_policy_id: str | None
    vacm_policy_sha256: str | None
    replay_cache_entries: int


class SnmpV3MockAgent:
    def __init__(
        self,
        entries: Mapping[str | tuple[int, ...], SnmpValue],
        *,
        credentials: UsmCredentials,
        engine: UsmEngineState,
        salt_store: SqliteUsmSaltStore,
        writable_oids: tuple[str | tuple[int, ...], ...] = (),
        max_response_bytes: int = 65507,
        engine_store: SqliteSnmpV3EngineStore | None = None,
        vacm_policy: SnmpVacmPolicy | None = None,
        max_replay_entries: int = 4096,
        clock_seconds: Callable[[], float] = time.monotonic,
    ) -> None:
        if not entries:
            raise ValueError("SNMPv3 mock agent requires at least one MIB entry")
        if not isinstance(credentials, UsmCredentials):
            raise TypeError("credentials must be UsmCredentials")
        if not isinstance(engine, UsmEngineState):
            raise TypeError("engine must be UsmEngineState")
        if not isinstance(salt_store, SqliteUsmSaltStore):
            raise TypeError("salt_store must be SqliteUsmSaltStore")
        if engine_store is not None and not isinstance(engine_store, SqliteSnmpV3EngineStore):
            raise TypeError("engine_store must be SqliteSnmpV3EngineStore")
        if vacm_policy is not None and not isinstance(vacm_policy, SnmpVacmPolicy):
            raise TypeError("vacm_policy must be SnmpVacmPolicy")
        if vacm_policy is not None and vacm_policy.user_name != credentials.user_name:
            raise ValueError("SNMP VACM user must match the USM credential")
        if (
            isinstance(max_replay_entries, bool)
            or not isinstance(max_replay_entries, int)
            or not 1 <= max_replay_entries <= 100_000
        ):
            raise ValueError("max_replay_entries must be from 1 through 100000")
        if not callable(clock_seconds):
            raise TypeError("clock_seconds must be callable")
        if (
            isinstance(max_response_bytes, bool)
            or not isinstance(max_response_bytes, int)
            or not 484 <= max_response_bytes <= 65507
        ):
            raise ValueError("max_response_bytes must be from 484 through 65507")
        normalized: dict[tuple[int, ...], SnmpValue] = {}
        for oid, value in entries.items():
            if not isinstance(value, SnmpValue):
                raise TypeError("mock MIB values must be SnmpValue")
            parsed = parse_oid(oid)
            if parsed in normalized:
                raise ValueError("mock MIB contains a duplicate OID")
            normalized[parsed] = value
        self._entries = normalized
        self._writable_oids = {parse_oid(oid) for oid in writable_oids}
        if not self._writable_oids.issubset(self._entries):
            raise ValueError("writable OIDs must exist in the SNMPv3 mock MIB")
        self._ordered_oids = tuple(sorted(normalized))
        self._credentials = credentials
        self._clock_seconds = clock_seconds
        self._engine_clock_anchor = float(clock_seconds())
        if not math.isfinite(self._engine_clock_anchor):
            raise ValueError("SNMPv3 engine clock must return a finite value")
        self._engine_store = engine_store
        self._engine = engine_store.activate(engine) if engine_store is not None else engine
        self._keys = derive_localized_keys(credentials, self._engine.engine_id)
        self._salt_store = salt_store
        self._vacm_policy = vacm_policy
        self._ordered_read_oids = tuple(
            oid for oid in self._ordered_oids if vacm_policy is None or vacm_policy.allows_read(oid)
        )
        self._max_replay_entries = max_replay_entries
        self._replay_cache: dict[str, tuple[int, int]] = {}
        self._max_response_bytes = max_response_bytes
        self._transport: asyncio.DatagramTransport | None = None
        self._closed = asyncio.Event()
        self._datagrams_received = 0
        self._responses_sent = 0
        self._discovery_reports = 0
        self._auth_failures = 0
        self._time_window_reports = 0
        self._malformed_requests = 0
        self._set_requests = 0
        self._access_denials = 0
        self._replay_rejections = 0
        self._report_counters: dict[tuple[int, ...], int] = {}

    @classmethod
    async def start(
        cls,
        entries: Mapping[str | tuple[int, ...], SnmpValue],
        *,
        credentials: UsmCredentials,
        engine: UsmEngineState,
        salt_store: SqliteUsmSaltStore,
        writable_oids: tuple[str | tuple[int, ...], ...] = (),
        host: str = "127.0.0.1",
        port: int = 0,
        max_response_bytes: int = 65507,
        engine_store: SqliteSnmpV3EngineStore | None = None,
        vacm_policy: SnmpVacmPolicy | None = None,
        max_replay_entries: int = 4096,
        clock_seconds: Callable[[], float] = time.monotonic,
    ) -> SnmpV3MockAgent:
        address = ipaddress.ip_address(host)
        if address.is_unspecified or address.is_multicast:
            raise ValueError("SNMPv3 mock agent requires one exact unicast listener address")
        if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535:
            raise ValueError("port must be from 0 through 65535")
        agent = cls(
            entries,
            credentials=credentials,
            engine=engine,
            salt_store=salt_store,
            writable_oids=writable_oids,
            max_response_bytes=max_response_bytes,
            engine_store=engine_store,
            vacm_policy=vacm_policy,
            max_replay_entries=max_replay_entries,
            clock_seconds=clock_seconds,
        )
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _SnmpV3AgentProtocol(agent),
            local_addr=(host, port),
        )
        agent._transport = transport
        return agent

    @property
    def local_address(self) -> tuple[str, int]:
        if self._transport is None:
            raise RuntimeError("SNMPv3 mock agent is not running")
        host, port = self._transport.get_extra_info("sockname")[:2]
        return str(host), int(port)

    @property
    def engine(self) -> UsmEngineState:
        self._refresh_engine_time()
        return self._engine

    @property
    def stats(self) -> SnmpV3MockAgentStats:
        return SnmpV3MockAgentStats(
            datagrams_received=self._datagrams_received,
            responses_sent=self._responses_sent,
            discovery_reports=self._discovery_reports,
            auth_failures=self._auth_failures,
            time_window_reports=self._time_window_reports,
            malformed_requests=self._malformed_requests,
            set_requests=self._set_requests,
            access_denials=self._access_denials,
            replay_rejections=self._replay_rejections,
        )

    @property
    def evidence(self) -> SnmpV3MockAgentEvidence:
        self._refresh_engine_time()
        previous = self._engine_store.previous_state if self._engine_store is not None else None
        return SnmpV3MockAgentEvidence(
            engine_id_hex=self._engine.engine_id.hex(),
            engine_boots=self._engine.engine_boots,
            engine_time=self._engine.engine_time,
            persistent_engine_state=self._engine_store is not None,
            engine_generation=(
                self._engine_store.generation if self._engine_store is not None else None
            ),
            previous_engine_boots=(previous.engine_boots if previous else None),
            previous_engine_time=(previous.engine_time if previous else None),
            localized_key_id=localized_key_id(self._engine.engine_id, self._keys.privacy_key),
            vacm_policy_id=(self._vacm_policy.policy_id if self._vacm_policy else None),
            vacm_policy_sha256=(self._vacm_policy.policy_sha256 if self._vacm_policy else None),
            replay_cache_entries=len(self._replay_cache),
        )

    def advance_time(self, seconds: int) -> None:
        if isinstance(seconds, bool) or not isinstance(seconds, int) or seconds < 0:
            raise ValueError("engine time increment must be a non-negative integer")
        self._refresh_engine_time()
        next_time = self._engine.engine_time + seconds
        if next_time > 0x7FFFFFFF:
            raise ValueError("engine time would overflow")
        self._engine = UsmEngineState(
            self._engine.engine_id,
            self._engine.engine_boots,
            next_time,
        )
        if self._engine_store is not None:
            self._engine_store.save(self._engine)

    def restart(self) -> None:
        self._refresh_engine_time()
        if self._engine.engine_boots == 0x7FFFFFFF:
            raise ValueError("engine boots would overflow")
        self._engine = (
            self._engine_store.restart(self._engine)
            if self._engine_store is not None
            else UsmEngineState(
                self._engine.engine_id,
                self._engine.engine_boots + 1,
                0,
            )
        )
        self._replay_cache.clear()
        self._engine_clock_anchor = float(self._clock_seconds())

    async def close(self) -> None:
        self._refresh_engine_time()
        if self._engine_store is not None:
            self._engine_store.save(self._engine)
        if self._transport is None:
            return
        self._transport.close()
        await self._closed.wait()
        self._transport = None

    def _datagram_received(
        self,
        data: bytes,
        address: tuple[str, int],
        transport: asyncio.DatagramTransport,
    ) -> None:
        self._datagrams_received += 1
        self._refresh_engine_time()
        try:
            envelope = _parse_v3_envelope(data, SnmpCodecLimits())
        except Exception:
            self._malformed_requests += 1
            return
        message_id = envelope[0]
        request_engine_id = envelope[3]
        user_name = envelope[6]
        authenticated = bool(envelope[2] & 0x01)
        encrypted = bool(envelope[2] & 0x02)
        if not request_engine_id and not authenticated and not encrypted:
            try:
                discovery = decode_v3_message(data)
            except SnmpV3Error:
                self._malformed_requests += 1
                return
            self._discovery_reports += 1
            response = encode_v3_report(
                message_id=message_id,
                request_id=discovery.pdu.request_id,
                engine=self._engine,
                report_varbind=self._report_varbind(USM_STATS_UNKNOWN_ENGINE_IDS),
            )
            self._send(transport, response, address)
            return
        if request_engine_id != self._engine.engine_id:
            response = encode_v3_report(
                message_id=message_id,
                request_id=0,
                engine=self._engine,
                report_varbind=self._report_varbind(USM_STATS_UNKNOWN_ENGINE_IDS),
            )
            self._send(transport, response, address)
            return
        if user_name != self._credentials.user_name:
            response = encode_v3_report(
                message_id=message_id,
                request_id=0,
                engine=self._engine,
                report_varbind=self._report_varbind(USM_STATS_UNKNOWN_USER_NAMES),
            )
            self._send(transport, response, address)
            return
        try:
            request = decode_v3_message(data, keys=self._keys)
        except SnmpV3Error as cause:
            if cause.code == "SNMP_USM_AUTH_FAILED":
                self._auth_failures += 1
                response = encode_v3_report(
                    message_id=message_id,
                    request_id=0,
                    engine=self._engine,
                    report_varbind=self._report_varbind(USM_STATS_WRONG_DIGESTS),
                )
                self._send(transport, response, address)
            elif cause.code == "SNMP_USM_DECRYPT_FAILED":
                response = encode_v3_authenticated_report(
                    message_id=message_id,
                    request_id=0,
                    engine=self._engine,
                    report_varbind=self._report_varbind(USM_STATS_DECRYPTION_ERRORS),
                    user_name=self._credentials.user_name,
                    keys=self._keys,
                )
                self._send(transport, response, address)
            else:
                self._malformed_requests += 1
            return
        if (
            request.engine_boots != self._engine.engine_boots
            or abs(request.engine_time - self._engine.engine_time) > 150
        ):
            self._time_window_reports += 1
            response = self._authenticated_report(
                message_id,
                request.pdu.request_id,
                USM_STATS_NOT_IN_TIME_WINDOWS,
            )
            self._send(transport, response, address)
            return
        if self._is_replay(data):
            self._replay_rejections += 1
            self._time_window_reports += 1
            response = self._authenticated_report(
                message_id,
                request.pdu.request_id,
                USM_STATS_NOT_IN_TIME_WINDOWS,
            )
            self._send(transport, response, address)
            return
        response_varbinds: tuple[SnmpVarBind, ...]
        error_status = 0
        error_index = 0
        access_error = self._access_error(request)
        if access_error is not None:
            self._access_denials += 1
            response_varbinds = request.pdu.varbinds
            error_status, error_index = access_error
        elif request.pdu.pdu_type is SnmpPduType.GET_REQUEST:
            response_varbinds = self._get(request.pdu.varbinds)
        elif request.pdu.pdu_type is SnmpPduType.GET_NEXT_REQUEST:
            response_varbinds = self._get_next(request.pdu.varbinds)
        elif request.pdu.pdu_type is SnmpPduType.GET_BULK_REQUEST:
            response_varbinds = self._get_bulk(
                request.pdu.varbinds,
                non_repeaters=request.pdu.error_status,
                max_repetitions=request.pdu.error_index,
            )
        elif request.pdu.pdu_type is SnmpPduType.SET_REQUEST:
            self._set_requests += 1
            response_varbinds, error_status, error_index = self._set(
                request.pdu.varbinds,
            )
        else:
            response_varbinds = request.pdu.varbinds
            error_status = 5
            error_index = 1 if request.pdu.varbinds else 0
        response = self._response(
            message_id=message_id,
            request_id=request.pdu.request_id,
            pdu_type=SnmpPduType.RESPONSE,
            varbinds=response_varbinds,
            error_status=error_status,
            error_index=error_index,
            context_engine_id=request.context_engine_id,
            context_name=request.context_name,
        )
        if len(response) > self._max_response_bytes:
            response = self._response(
                message_id=message_id,
                request_id=request.pdu.request_id,
                pdu_type=SnmpPduType.RESPONSE,
                varbinds=(),
                error_status=1,
                error_index=0,
                context_engine_id=request.context_engine_id,
                context_name=request.context_name,
            )
        self._send(transport, response, address)

    def _response(
        self,
        *,
        message_id: int,
        request_id: int,
        pdu_type: SnmpPduType,
        varbinds: tuple[SnmpVarBind, ...],
        error_status: int,
        error_index: int,
        context_engine_id: bytes,
        context_name: bytes,
    ) -> bytes:
        salt = self._reserve_salt()
        return encode_v3_message(
            message_id=message_id,
            max_size=self._max_response_bytes,
            reportable=False,
            engine=self._engine,
            user_name=self._credentials.user_name,
            keys=self._keys,
            salt=salt,
            context_engine_id=context_engine_id,
            context_name=context_name,
            pdu_type=pdu_type,
            request_id=request_id,
            error_status=error_status,
            error_index=error_index,
            varbinds=varbinds,
        )

    def _authenticated_report(
        self,
        message_id: int,
        request_id: int,
        report_oid: tuple[int, ...],
    ) -> bytes:
        return encode_v3_report(
            message_id=message_id,
            request_id=request_id,
            engine=self._engine,
            report_varbind=self._report_varbind(report_oid),
            user_name=self._credentials.user_name,
            keys=self._keys,
            salt=self._reserve_salt(),
        )

    def _reserve_salt(self) -> int:
        return self._salt_store.reserve(
            localized_key_id(self._engine.engine_id, self._keys.privacy_key)
        )

    def _report_varbind(self, oid: tuple[int, ...]) -> SnmpVarBind:
        count = self._report_counters.get(oid, 0) + 1
        self._report_counters[oid] = count
        return SnmpVarBind(oid, unsigned_value("COUNTER32", count))

    def _is_replay(self, data: bytes) -> bool:
        digest = hashlib.sha256(data).hexdigest()
        if digest in self._replay_cache:
            return True
        stale = [
            key
            for key, (boots, engine_time) in self._replay_cache.items()
            if boots != self._engine.engine_boots or self._engine.engine_time - engine_time > 150
        ]
        for key in stale:
            del self._replay_cache[key]
        self._replay_cache[digest] = (
            self._engine.engine_boots,
            self._engine.engine_time,
        )
        while len(self._replay_cache) > self._max_replay_entries:
            del self._replay_cache[next(iter(self._replay_cache))]
        return False

    def _refresh_engine_time(self) -> None:
        now = float(self._clock_seconds())
        if not math.isfinite(now) or now < self._engine_clock_anchor:
            raise ValueError("SNMPv3 engine clock moved backwards or is non-finite")
        elapsed = int(now - self._engine_clock_anchor)
        if elapsed <= 0:
            return
        next_time = self._engine.engine_time + elapsed
        if next_time > 0x7FFFFFFF:
            raise ValueError("SNMPv3 engine time exhausted before restart")
        self._engine = UsmEngineState(
            self._engine.engine_id,
            self._engine.engine_boots,
            next_time,
        )
        self._engine_clock_anchor += elapsed
        if self._engine_store is not None:
            self._engine_store.save(self._engine)

    def _access_error(self, request) -> tuple[int, int] | None:
        policy = self._vacm_policy
        if policy is None:
            return None
        if (
            request.context_engine_id != self._engine.engine_id
            or request.context_name != policy.context_name
        ):
            return 16, 0
        if request.pdu.pdu_type is SnmpPduType.GET_REQUEST:
            for index, varbind in enumerate(request.pdu.varbinds, start=1):
                if not policy.allows_read(varbind.oid):
                    return 6, index
        elif request.pdu.pdu_type is SnmpPduType.SET_REQUEST:
            for index, varbind in enumerate(request.pdu.varbinds, start=1):
                if not policy.allows_write(varbind.oid):
                    return 6, index
        return None

    def _get(self, varbinds: tuple[SnmpVarBind, ...]) -> tuple[SnmpVarBind, ...]:
        return tuple(
            SnmpVarBind(
                varbind.oid,
                self._entries.get(varbind.oid, exception_value("NO_SUCH_OBJECT")),
            )
            for varbind in varbinds
        )

    def _get_next(self, varbinds: tuple[SnmpVarBind, ...]) -> tuple[SnmpVarBind, ...]:
        return tuple(self._next_or_end(varbind.oid) for varbind in varbinds)

    def _get_bulk(
        self,
        varbinds: tuple[SnmpVarBind, ...],
        *,
        non_repeaters: int,
        max_repetitions: int,
    ) -> tuple[SnmpVarBind, ...]:
        non_repeaters = min(max(non_repeaters, 0), len(varbinds))
        max_repetitions = max(max_repetitions, 0)
        results: list[SnmpVarBind] = []
        for varbind in varbinds[:non_repeaters]:
            results.append(self._next_or_end(varbind.oid))
        cursors = [varbind.oid for varbind in varbinds[non_repeaters:]]
        for _ in range(max_repetitions):
            for index, cursor in enumerate(cursors):
                result = self._next_or_end(cursor)
                results.append(result)
                if result.value.exception is None:
                    cursors[index] = result.oid
        return tuple(results)

    def _set(
        self,
        varbinds: tuple[SnmpVarBind, ...],
    ) -> tuple[tuple[SnmpVarBind, ...], int, int]:
        for index, varbind in enumerate(varbinds, start=1):
            current = self._entries.get(varbind.oid)
            if current is None:
                return varbinds, 11, index
            if varbind.oid not in self._writable_oids:
                return varbinds, 17, index
            if varbind.value.tag != current.tag:
                return varbinds, 7, index
            if varbind.value.exception is not None:
                return varbinds, 10, index
        for varbind in varbinds:
            self._entries[varbind.oid] = varbind.value
        return varbinds, 0, 0

    def _next_or_end(self, oid: tuple[int, ...]) -> SnmpVarBind:
        next_oid = next(
            (candidate for candidate in self._ordered_read_oids if candidate > oid),
            None,
        )
        if next_oid is None:
            return SnmpVarBind(oid, exception_value("END_OF_MIB_VIEW"))
        return SnmpVarBind(next_oid, self._entries[next_oid])

    def _send(
        self,
        transport: asyncio.DatagramTransport,
        response: bytes,
        address: tuple[str, int],
    ) -> None:
        transport.sendto(response, address)
        self._responses_sent += 1

    def _connection_lost(self) -> None:
        self._closed.set()


class _SnmpV3AgentProtocol(asyncio.DatagramProtocol):
    def __init__(self, agent: SnmpV3MockAgent) -> None:
        self._agent = agent
        self._transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self._transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if self._transport is not None:
            self._agent._datagram_received(data, addr, self._transport)

    def connection_lost(self, exc: Exception | None) -> None:
        del exc
        self._agent._connection_lost()
