"""Deterministic loopback SNMP v1/v2c agent for local manager verification."""

from __future__ import annotations

import asyncio
import ipaddress
from collections.abc import Mapping
from dataclasses import dataclass

from .codec import (
    SnmpCodecError,
    SnmpPduType,
    SnmpValue,
    SnmpVarBind,
    SnmpVersion,
    decode_message,
    encode_message,
    exception_value,
    parse_oid,
)


@dataclass(frozen=True, slots=True)
class SnmpMockAgentStats:
    datagrams_received: int
    responses_sent: int
    malformed_requests: int
    community_mismatches: int
    set_requests: int


class SnmpMockAgent:
    def __init__(
        self,
        entries: Mapping[str | tuple[int, ...], SnmpValue],
        *,
        community: bytes,
        writable_oids: tuple[str | tuple[int, ...], ...] = (),
        max_response_bytes: int = 65507,
    ) -> None:
        if not entries:
            raise ValueError("mock SNMP agent requires at least one MIB entry")
        if not isinstance(community, bytes) or not community or len(community) > 255:
            raise ValueError("community must contain 1 through 255 bytes")
        if (
            isinstance(max_response_bytes, bool)
            or not isinstance(max_response_bytes, int)
            or not 64 <= max_response_bytes <= 65507
        ):
            raise ValueError("max_response_bytes must be from 64 through 65507")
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
            raise ValueError("writable OIDs must exist in the mock MIB")
        self._ordered_oids = tuple(sorted(normalized))
        self._community = community
        self._max_response_bytes = max_response_bytes
        self._transport: asyncio.DatagramTransport | None = None
        self._closed = asyncio.Event()
        self._datagrams_received = 0
        self._responses_sent = 0
        self._malformed_requests = 0
        self._community_mismatches = 0
        self._set_requests = 0

    @classmethod
    async def start(
        cls,
        entries: Mapping[str | tuple[int, ...], SnmpValue],
        *,
        community: bytes = b"public",
        writable_oids: tuple[str | tuple[int, ...], ...] = (),
        host: str = "127.0.0.1",
        port: int = 0,
        max_response_bytes: int = 65507,
    ) -> SnmpMockAgent:
        address = ipaddress.ip_address(host)
        if address.is_unspecified or address.is_multicast:
            raise ValueError("SNMP mock agent requires one exact unicast listener address")
        if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535:
            raise ValueError("port must be from 0 through 65535")
        agent = cls(
            entries,
            community=community,
            writable_oids=writable_oids,
            max_response_bytes=max_response_bytes,
        )
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _MockAgentProtocol(agent),
            local_addr=(host, port),
        )
        agent._transport = transport
        return agent

    @property
    def local_address(self) -> tuple[str, int]:
        if self._transport is None:
            raise RuntimeError("SNMP mock agent is not running")
        host, port = self._transport.get_extra_info("sockname")[:2]
        return str(host), int(port)

    @property
    def stats(self) -> SnmpMockAgentStats:
        return SnmpMockAgentStats(
            datagrams_received=self._datagrams_received,
            responses_sent=self._responses_sent,
            malformed_requests=self._malformed_requests,
            community_mismatches=self._community_mismatches,
            set_requests=self._set_requests,
        )

    async def close(self) -> None:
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
        try:
            request = decode_message(data)
        except SnmpCodecError:
            self._malformed_requests += 1
            return
        if request.community != self._community:
            self._community_mismatches += 1
            return
        response_varbinds: tuple[SnmpVarBind, ...]
        error_status = 0
        error_index = 0
        if request.pdu_type is SnmpPduType.GET_REQUEST:
            response_varbinds, error_status, error_index = self._get(
                request.version,
                request.varbinds,
            )
        elif request.pdu_type is SnmpPduType.GET_NEXT_REQUEST:
            response_varbinds, error_status, error_index = self._get_next(
                request.version,
                request.varbinds,
            )
        elif request.pdu_type is SnmpPduType.GET_BULK_REQUEST:
            if request.version is SnmpVersion.V1:
                self._malformed_requests += 1
                return
            response_varbinds = self._get_bulk(
                request.varbinds,
                non_repeaters=request.error_status,
                max_repetitions=request.error_index,
            )
        elif request.pdu_type is SnmpPduType.SET_REQUEST:
            self._set_requests += 1
            response_varbinds, error_status, error_index = self._set(
                request.version,
                request.varbinds,
            )
        else:
            response_varbinds = request.varbinds
            error_status = 5
            error_index = 1 if request.varbinds else 0
        response = encode_message(
            version=request.version,
            community=request.community,
            pdu_type=SnmpPduType.RESPONSE,
            request_id=request.request_id,
            error_status=error_status,
            error_index=error_index,
            varbinds=response_varbinds,
        )
        if len(response) > self._max_response_bytes:
            response = encode_message(
                version=request.version,
                community=request.community,
                pdu_type=SnmpPduType.RESPONSE,
                request_id=request.request_id,
                error_status=1,
                error_index=0,
            )
        transport.sendto(response, address)
        self._responses_sent += 1

    def _get(
        self,
        version: SnmpVersion,
        varbinds: tuple[SnmpVarBind, ...],
    ) -> tuple[tuple[SnmpVarBind, ...], int, int]:
        results: list[SnmpVarBind] = []
        for index, varbind in enumerate(varbinds, start=1):
            value = self._entries.get(varbind.oid)
            if value is None:
                if version is SnmpVersion.V1:
                    return varbinds, 2, index
                value = exception_value("NO_SUCH_OBJECT")
            results.append(SnmpVarBind(varbind.oid, value))
        return tuple(results), 0, 0

    def _get_next(
        self,
        version: SnmpVersion,
        varbinds: tuple[SnmpVarBind, ...],
    ) -> tuple[tuple[SnmpVarBind, ...], int, int]:
        results: list[SnmpVarBind] = []
        for index, varbind in enumerate(varbinds, start=1):
            next_oid = self._next_oid(varbind.oid)
            if next_oid is None:
                if version is SnmpVersion.V1:
                    return varbinds, 2, index
                results.append(
                    SnmpVarBind(
                        varbind.oid,
                        exception_value("END_OF_MIB_VIEW"),
                    )
                )
            else:
                results.append(SnmpVarBind(next_oid, self._entries[next_oid]))
        return tuple(results), 0, 0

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
        repeaters = list(varbinds[non_repeaters:])
        cursors = [varbind.oid for varbind in repeaters]
        for _ in range(max_repetitions):
            for index, cursor in enumerate(cursors):
                result = self._next_or_end(cursor)
                results.append(result)
                if result.value.exception is None:
                    cursors[index] = result.oid
        return tuple(results)

    def _set(
        self,
        version: SnmpVersion,
        varbinds: tuple[SnmpVarBind, ...],
    ) -> tuple[tuple[SnmpVarBind, ...], int, int]:
        for index, varbind in enumerate(varbinds, start=1):
            current = self._entries.get(varbind.oid)
            if current is None:
                return varbinds, (2 if version is SnmpVersion.V1 else 11), index
            if varbind.oid not in self._writable_oids:
                return varbinds, (4 if version is SnmpVersion.V1 else 17), index
            if varbind.value.tag != current.tag:
                return varbinds, (3 if version is SnmpVersion.V1 else 7), index
            if varbind.value.exception is not None:
                return varbinds, (3 if version is SnmpVersion.V1 else 10), index
        for varbind in varbinds:
            self._entries[varbind.oid] = varbind.value
        return varbinds, 0, 0

    def _next_or_end(self, oid: tuple[int, ...]) -> SnmpVarBind:
        next_oid = self._next_oid(oid)
        if next_oid is None:
            return SnmpVarBind(oid, exception_value("END_OF_MIB_VIEW"))
        return SnmpVarBind(next_oid, self._entries[next_oid])

    def _next_oid(self, oid: tuple[int, ...]) -> tuple[int, ...] | None:
        return next((candidate for candidate in self._ordered_oids if candidate > oid), None)

    def _connection_lost(self) -> None:
        self._closed.set()


class _MockAgentProtocol(asyncio.DatagramProtocol):
    def __init__(self, agent: SnmpMockAgent) -> None:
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
