"""Policy-gated deterministic SNMP v1/v2c lab agent."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import ipaddress
import json
import math
import time
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from netverify.security import SecretValue

from .agent_mib_import import SnmpAgentMibImportResult
from .agent_policy import (
    SnmpAgentLegacyPolicy,
    validate_agent_legacy_policy,
)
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

RestartStatePolicy = Literal["reset", "persist"]


class SnmpAgentError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class SnmpOidFixture:
    """Optional deterministic behavior attached to one exact OID."""

    error_status: int | None = None
    delay_seconds: float = 0.0
    drop: bool = False
    wrong_type: SnmpValue | None = None
    counter_increment: int | None = None
    counter_modulus: int | None = None
    sequence: tuple[SnmpValue, ...] = ()

    def __post_init__(self) -> None:
        if self.error_status is not None and (
            isinstance(self.error_status, bool)
            or not isinstance(self.error_status, int)
            or not 1 <= self.error_status <= 18
        ):
            raise ValueError("fixture error_status must be from 1 through 18")
        if (
            isinstance(self.delay_seconds, bool)
            or not isinstance(self.delay_seconds, int | float)
            or not math.isfinite(self.delay_seconds)
            or self.delay_seconds < 0
        ):
            raise ValueError("fixture delay must be a finite non-negative number")
        if not isinstance(self.drop, bool):
            raise TypeError("fixture drop must be bool")
        if self.wrong_type is not None and not isinstance(self.wrong_type, SnmpValue):
            raise TypeError("fixture wrong_type must be SnmpValue")
        if self.counter_increment is not None and (
            isinstance(self.counter_increment, bool)
            or not isinstance(self.counter_increment, int)
            or self.counter_increment < 0
        ):
            raise ValueError("fixture counter increment must be non-negative")
        if self.counter_modulus is not None and (
            isinstance(self.counter_modulus, bool)
            or not isinstance(self.counter_modulus, int)
            or self.counter_modulus < 2
        ):
            raise ValueError("fixture counter modulus must be at least two")
        if self.counter_modulus is not None and self.counter_increment is None:
            raise ValueError("fixture counter modulus requires counter increment")
        if self.sequence and self.counter_increment is not None:
            raise ValueError("fixture sequence and counter cannot both mutate one OID")
        if any(not isinstance(value, SnmpValue) for value in self.sequence):
            raise TypeError("fixture sequence values must be SnmpValue")


@dataclass(frozen=True, slots=True)
class SnmpAgentStats:
    datagrams_received: int
    responses_sent: int
    malformed_requests: int
    policy_rejections: int
    community_mismatches: int
    rate_limited: int
    fixture_drops: int
    delayed_responses: int
    set_requests: int


@dataclass(frozen=True, slots=True)
class SnmpAgentEvidence:
    policy_id: str
    lease_id: str
    listener: str
    client_cidr: str
    allowed_versions: tuple[str, ...]
    restart_state_policy: RestartStatePolicy
    restored_persisted_state: bool
    fixture_definition_sha256: str
    state_sha256: str
    mib_import_result_key: str | None
    mib_import_approval_id: str | None
    mib_module: str | None
    mib_revision: str | None
    mib_source: str | None
    mib_license: str | None
    mib_source_sha256: str | None
    mib_manifest_sha256: str | None
    mib_fixture_sha256: str | None
    mib_import_sha256: str | None


@dataclass(frozen=True, slots=True)
class _Dispatch:
    response: bytes
    delay_seconds: float
    drop: bool


class SnmpV1V2Agent:
    """Local-only agent with signed listener scope and deterministic fixtures."""

    def __init__(
        self,
        entries: Mapping[str | tuple[int, ...], SnmpValue],
        *,
        community: SecretValue,
        secret_policy_id: str,
        policy: SnmpAgentLegacyPolicy,
        writable_oids: tuple[str | tuple[int, ...], ...] = (),
        fixtures: Mapping[str | tuple[int, ...], SnmpOidFixture] | None = None,
        restart_state_policy: RestartStatePolicy = "reset",
        state_path: Path | None = None,
        mib_import: SnmpAgentMibImportResult | None = None,
        clock_ns: Callable[[], int] = time.time_ns,
    ) -> None:
        if not entries:
            raise ValueError("SNMP agent requires at least one MIB entry")
        if not isinstance(community, SecretValue):
            raise TypeError("SNMP agent community must be SecretValue")
        community_bytes = community.reveal_bytes()
        if len(community_bytes) > 255:
            raise ValueError("SNMP agent community must contain at most 255 bytes")
        if not isinstance(secret_policy_id, str) or not secret_policy_id:
            raise ValueError("SNMP agent secret policy ID is required")
        if not isinstance(policy, SnmpAgentLegacyPolicy):
            raise TypeError("SNMP agent policy is required")
        if restart_state_policy not in {"reset", "persist"}:
            raise ValueError("restart state policy must be reset or persist")
        if restart_state_policy == "persist" and state_path is None:
            raise ValueError("persist restart policy requires a state path")
        if state_path is not None and not isinstance(state_path, Path):
            raise TypeError("SNMP agent state path must be pathlib.Path")
        if not callable(clock_ns):
            raise TypeError("SNMP agent clock must be callable")

        normalized: dict[tuple[int, ...], SnmpValue] = {}
        for oid, value in entries.items():
            if not isinstance(value, SnmpValue):
                raise TypeError("SNMP agent MIB values must be SnmpValue")
            parsed = parse_oid(oid)
            if parsed in normalized:
                raise ValueError("SNMP agent MIB contains a duplicate OID")
            normalized[parsed] = value
        writable = {parse_oid(oid) for oid in writable_oids}
        if not writable.issubset(normalized):
            raise ValueError("writable OIDs must exist in the agent MIB")
        if mib_import is not None:
            if not isinstance(mib_import, SnmpAgentMibImportResult):
                raise TypeError("SNMP agent MIB import must be SnmpAgentMibImportResult")
            if normalized != mib_import.agent_entries():
                raise SnmpAgentError(
                    "SNMP_AGENT_MIB_IMPORT_ENTRIES_MISMATCH",
                    "agent entries do not match the approved MIB import",
                )
            if writable != set(mib_import.writable_oids):
                raise SnmpAgentError(
                    "SNMP_AGENT_MIB_IMPORT_ACCESS_MISMATCH",
                    "agent writable OIDs do not match the approved MIB access",
                )
        normalized_fixtures = {parse_oid(oid): fixture for oid, fixture in (fixtures or {}).items()}
        if any(not isinstance(item, SnmpOidFixture) for item in normalized_fixtures.values()):
            raise TypeError("SNMP agent fixtures must be SnmpOidFixture")
        if not set(normalized_fixtures).issubset(normalized):
            raise ValueError("fixture OIDs must exist in the agent MIB")
        for oid, fixture in normalized_fixtures.items():
            value = normalized[oid]
            if fixture.counter_increment is not None and (
                value.tag not in {0x41, 0x42, 0x43, 0x46} or not isinstance(value.value, int)
            ):
                raise ValueError("changing counter fixture requires an unsigned value")

        self._entries = normalized
        self._ordered_oids = tuple(sorted(normalized))
        self._writable_oids = writable
        self._fixtures = normalized_fixtures
        self._sequence_indices = {
            oid: 0 for oid, item in normalized_fixtures.items() if item.sequence
        }
        self._community = community
        self._secret_policy_id = secret_policy_id
        self._policy = policy
        self._mib_import = mib_import
        minimum_response = encode_message(
            version=SnmpVersion.V2C,
            community=community_bytes,
            pdu_type=SnmpPduType.RESPONSE,
            request_id=0,
            error_status=1,
        )
        if len(minimum_response) > policy.max_response_bytes:
            raise SnmpAgentError(
                "SNMP_AGENT_RESPONSE_LIMIT_TOO_SMALL",
                "response limit cannot contain a minimal tooBig response",
            )
        self._restart_state_policy = restart_state_policy
        self._state_path = state_path.resolve() if state_path is not None else None
        self._clock_ns = clock_ns
        self._definition_sha256 = self._definition_hash()
        self._restored = False
        if restart_state_policy == "persist" and self._state_path is not None:
            self._restored = self._load_state()

        self._transport: asyncio.DatagramTransport | None = None
        self._closed = asyncio.Event()
        self._scheduled: set[asyncio.TimerHandle] = set()
        self._request_times: dict[str, deque[int]] = {}
        self._datagrams_received = 0
        self._responses_sent = 0
        self._malformed_requests = 0
        self._policy_rejections = 0
        self._community_mismatches = 0
        self._rate_limited = 0
        self._fixture_drops = 0
        self._delayed_responses = 0
        self._set_requests = 0

    @classmethod
    async def start(
        cls,
        entries: Mapping[str | tuple[int, ...], SnmpValue],
        *,
        community: SecretValue,
        secret_policy_id: str,
        policy: SnmpAgentLegacyPolicy,
        policy_public_key: Ed25519PublicKey,
        writable_oids: tuple[str | tuple[int, ...], ...] = (),
        fixtures: Mapping[str | tuple[int, ...], SnmpOidFixture] | None = None,
        restart_state_policy: RestartStatePolicy = "reset",
        state_path: Path | None = None,
        mib_import: SnmpAgentMibImportResult | None = None,
        host: str = "127.0.0.1",
        port: int = 0,
        clock_ns: Callable[[], int] = time.time_ns,
    ) -> SnmpV1V2Agent:
        address = ipaddress.ip_address(host)
        if address.is_unspecified or address.is_multicast:
            raise ValueError("SNMP agent requires one exact unicast listener address")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("policy-gated SNMP agent requires an exact non-zero port")
        now_ns = clock_ns()
        validate_agent_legacy_policy(
            policy,
            policy_public_key,
            now_ns=now_ns,
            listener_host=host,
            listener_port=port,
            secret_policy_id=secret_policy_id,
        )
        agent = cls(
            entries,
            community=community,
            secret_policy_id=secret_policy_id,
            policy=policy,
            writable_oids=writable_oids,
            fixtures=fixtures,
            restart_state_policy=restart_state_policy,
            state_path=state_path,
            mib_import=mib_import,
            clock_ns=clock_ns,
        )
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _AgentProtocol(agent),
            local_addr=(host, port),
        )
        agent._transport = transport
        return agent

    @property
    def local_address(self) -> tuple[str, int]:
        if self._transport is None:
            raise RuntimeError("SNMP agent is not running")
        host, port = self._transport.get_extra_info("sockname")[:2]
        return str(host), int(port)

    @property
    def stats(self) -> SnmpAgentStats:
        return SnmpAgentStats(
            datagrams_received=self._datagrams_received,
            responses_sent=self._responses_sent,
            malformed_requests=self._malformed_requests,
            policy_rejections=self._policy_rejections,
            community_mismatches=self._community_mismatches,
            rate_limited=self._rate_limited,
            fixture_drops=self._fixture_drops,
            delayed_responses=self._delayed_responses,
            set_requests=self._set_requests,
        )

    @property
    def evidence(self) -> SnmpAgentEvidence:
        mib_import = self._mib_import
        return SnmpAgentEvidence(
            policy_id=self._policy.policy_id,
            lease_id=self._policy.lease_id,
            listener=f"{self._policy.listener_host}:{self._policy.listener_port}",
            client_cidr=self._policy.client_cidr,
            allowed_versions=self._policy.allowed_versions,
            restart_state_policy=self._restart_state_policy,
            restored_persisted_state=self._restored,
            fixture_definition_sha256=self._definition_sha256,
            state_sha256=self._state_hash(),
            mib_import_result_key=(mib_import.result_key if mib_import else None),
            mib_import_approval_id=(mib_import.approval_id if mib_import else None),
            mib_module=(mib_import.module if mib_import else None),
            mib_revision=(mib_import.revision if mib_import else None),
            mib_source=(mib_import.source if mib_import else None),
            mib_license=(mib_import.license if mib_import else None),
            mib_source_sha256=(mib_import.mib_source_sha256 if mib_import else None),
            mib_manifest_sha256=(mib_import.manifest_sha256 if mib_import else None),
            mib_fixture_sha256=(mib_import.fixture_sha256 if mib_import else None),
            mib_import_sha256=(mib_import.import_sha256 if mib_import else None),
        )

    async def close(self) -> None:
        if self._transport is None:
            return
        for handle in tuple(self._scheduled):
            handle.cancel()
        self._scheduled.clear()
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
        if not self._request_allowed(request.version, address[0]):
            return
        if request.community != self._community.reveal_bytes():
            self._community_mismatches += 1
            return
        dispatch = self._dispatch(request)
        if dispatch.drop:
            self._fixture_drops += 1
            return
        if dispatch.delay_seconds:
            self._delayed_responses += 1
            handle: asyncio.TimerHandle | None = None

            def send_later() -> None:
                if handle is not None:
                    self._scheduled.discard(handle)
                if self._transport is transport:
                    transport.sendto(dispatch.response, address)
                    self._responses_sent += 1

            handle = asyncio.get_running_loop().call_later(
                dispatch.delay_seconds,
                send_later,
            )
            self._scheduled.add(handle)
            return
        transport.sendto(dispatch.response, address)
        self._responses_sent += 1

    def _request_allowed(self, version: SnmpVersion, client_host: str) -> bool:
        now_ns = self._clock_ns()
        version_text = "v1" if version is SnmpVersion.V1 else "v2c"
        try:
            client = ipaddress.ip_address(client_host)
        except ValueError:
            self._policy_rejections += 1
            return False
        if (
            not self._policy.issued_at_ns <= now_ns < self._policy.expires_at_ns
            or version_text not in self._policy.allowed_versions
            or client not in ipaddress.ip_network(self._policy.client_cidr, strict=True)
        ):
            self._policy_rejections += 1
            return False
        window = self._request_times.setdefault(client_host, deque())
        cutoff = now_ns - 1_000_000_000
        while window and window[0] <= cutoff:
            window.popleft()
        limit = max(1, math.floor(self._policy.max_rate_per_second))
        if len(window) >= limit:
            self._rate_limited += 1
            return False
        window.append(now_ns)
        return True

    def _dispatch(self, request) -> _Dispatch:
        response_varbinds: tuple[SnmpVarBind, ...]
        error_status = 0
        error_index = 0
        affected: tuple[tuple[int, ...], ...]
        if request.pdu_type is SnmpPduType.GET_REQUEST:
            response_varbinds, error_status, error_index, affected = self._get(
                request.version, request.varbinds
            )
        elif request.pdu_type is SnmpPduType.GET_NEXT_REQUEST:
            response_varbinds, error_status, error_index, affected = self._get_next(
                request.version, request.varbinds
            )
        elif request.pdu_type is SnmpPduType.GET_BULK_REQUEST:
            response_varbinds, affected = self._get_bulk(
                request.varbinds,
                non_repeaters=request.error_status,
                max_repetitions=request.error_index,
            )
        elif request.pdu_type is SnmpPduType.SET_REQUEST:
            self._set_requests += 1
            response_varbinds, error_status, error_index, affected = self._set(
                request.version, request.varbinds
            )
        else:
            response_varbinds = request.varbinds
            error_status = 5
            error_index = 1 if request.varbinds else 0
            affected = tuple(varbind.oid for varbind in request.varbinds)
        delay = max(
            (self._fixtures[oid].delay_seconds for oid in affected if oid in self._fixtures),
            default=0.0,
        )
        drop = any(self._fixtures[oid].drop for oid in affected if oid in self._fixtures)
        response = encode_message(
            version=request.version,
            community=request.community,
            pdu_type=SnmpPduType.RESPONSE,
            request_id=request.request_id,
            error_status=error_status,
            error_index=error_index,
            varbinds=response_varbinds,
        )
        if len(response) > self._policy.max_response_bytes:
            response = encode_message(
                version=request.version,
                community=request.community,
                pdu_type=SnmpPduType.RESPONSE,
                request_id=request.request_id,
                error_status=1,
                error_index=0,
            )
        return _Dispatch(response, delay, drop)

    def _get(self, version, varbinds):
        results: list[SnmpVarBind] = []
        affected: list[tuple[int, ...]] = []
        for index, varbind in enumerate(varbinds, start=1):
            value = self._entries.get(varbind.oid)
            if value is None:
                if version is SnmpVersion.V1:
                    return varbinds, 2, index, tuple(affected)
                results.append(SnmpVarBind(varbind.oid, exception_value("NO_SUCH_OBJECT")))
                continue
            affected.append(varbind.oid)
            fixture_error = self._fixture_error(varbind.oid)
            if fixture_error is not None:
                return varbinds, fixture_error, index, tuple(affected)
            results.append(SnmpVarBind(varbind.oid, self._read_value(varbind.oid)))
        return tuple(results), 0, 0, tuple(affected)

    def _get_next(self, version, varbinds):
        results: list[SnmpVarBind] = []
        affected: list[tuple[int, ...]] = []
        for index, varbind in enumerate(varbinds, start=1):
            next_oid = self._next_oid(varbind.oid)
            if next_oid is None:
                if version is SnmpVersion.V1:
                    return varbinds, 2, index, tuple(affected)
                results.append(SnmpVarBind(varbind.oid, exception_value("END_OF_MIB_VIEW")))
                continue
            affected.append(next_oid)
            fixture_error = self._fixture_error(next_oid)
            if fixture_error is not None:
                return varbinds, fixture_error, index, tuple(affected)
            results.append(SnmpVarBind(next_oid, self._read_value(next_oid)))
        return tuple(results), 0, 0, tuple(affected)

    def _get_bulk(self, varbinds, *, non_repeaters: int, max_repetitions: int):
        non_repeaters = min(max(non_repeaters, 0), len(varbinds))
        max_repetitions = max(max_repetitions, 0)
        results: list[SnmpVarBind] = []
        affected: list[tuple[int, ...]] = []
        for varbind in varbinds[:non_repeaters]:
            results.append(self._next_or_end(varbind.oid, affected))
        cursors = [varbind.oid for varbind in varbinds[non_repeaters:]]
        for _ in range(max_repetitions):
            for index, cursor in enumerate(cursors):
                result = self._next_or_end(cursor, affected)
                results.append(result)
                if result.value.exception is None:
                    cursors[index] = result.oid
        return tuple(results), tuple(affected)

    def _set(self, version, varbinds):
        affected: list[tuple[int, ...]] = []
        for index, varbind in enumerate(varbinds, start=1):
            current = self._entries.get(varbind.oid)
            if current is None:
                return varbinds, (2 if version is SnmpVersion.V1 else 11), index, tuple(affected)
            affected.append(varbind.oid)
            fixture_error = self._fixture_error(varbind.oid)
            if fixture_error is not None:
                return varbinds, fixture_error, index, tuple(affected)
            if varbind.oid not in self._writable_oids:
                return varbinds, (4 if version is SnmpVersion.V1 else 17), index, tuple(affected)
            if varbind.value.tag != current.tag:
                return varbinds, (3 if version is SnmpVersion.V1 else 7), index, tuple(affected)
            if varbind.value.exception is not None:
                return varbinds, (3 if version is SnmpVersion.V1 else 10), index, tuple(affected)
        for varbind in varbinds:
            self._entries[varbind.oid] = varbind.value
        self._persist_state()
        return varbinds, 0, 0, tuple(affected)

    def _next_or_end(self, oid, affected):
        next_oid = self._next_oid(oid)
        if next_oid is None:
            return SnmpVarBind(oid, exception_value("END_OF_MIB_VIEW"))
        affected.append(next_oid)
        fixture_error = self._fixture_error(next_oid)
        if fixture_error is not None:
            return SnmpVarBind(next_oid, exception_value("NO_SUCH_INSTANCE"))
        return SnmpVarBind(next_oid, self._read_value(next_oid))

    def _read_value(self, oid: tuple[int, ...]) -> SnmpValue:
        fixture = self._fixtures.get(oid)
        if fixture is None:
            return self._entries[oid]
        if fixture.sequence:
            index = self._sequence_indices[oid]
            value = fixture.sequence[index]
            self._sequence_indices[oid] = (index + 1) % len(fixture.sequence)
            self._persist_state()
        else:
            value = self._entries[oid]
        if fixture.counter_increment is not None:
            assert isinstance(value.value, int)
            modulus = fixture.counter_modulus or (2**64 if value.tag == 0x46 else 2**32)
            next_value = (value.value + fixture.counter_increment) % modulus
            self._entries[oid] = SnmpValue(
                value.type_name,
                value.tag,
                next_value,
                b"",
                str(next_value),
            )
            self._persist_state()
        return fixture.wrong_type or value

    def _fixture_error(self, oid: tuple[int, ...]) -> int | None:
        fixture = self._fixtures.get(oid)
        return fixture.error_status if fixture is not None else None

    def _next_oid(self, oid: tuple[int, ...]) -> tuple[int, ...] | None:
        return next((candidate for candidate in self._ordered_oids if candidate > oid), None)

    def _definition_hash(self) -> str:
        payload = {
            "entries": {
                _oid_text(oid): value.to_payload() for oid, value in sorted(self._entries.items())
            },
            "fixtures": {
                _oid_text(oid): {
                    "counter_increment": item.counter_increment,
                    "counter_modulus": item.counter_modulus,
                    "delay_seconds": item.delay_seconds,
                    "drop": item.drop,
                    "error_status": item.error_status,
                    "sequence": [value.to_payload() for value in item.sequence],
                    "wrong_type": item.wrong_type.to_payload() if item.wrong_type else None,
                }
                for oid, item in sorted(self._fixtures.items())
            },
            "writable_oids": sorted(_oid_text(oid) for oid in self._writable_oids),
            "mib_import": (
                self._mib_import.provenance_payload() if self._mib_import is not None else None
            ),
        }
        return hashlib.sha256(_canonical_json(payload)).hexdigest()

    def _state_payload(self) -> dict[str, object]:
        return {
            "definition_sha256": self._definition_sha256,
            "entries": {
                _oid_text(oid): value.to_payload() for oid, value in sorted(self._entries.items())
            },
            "sequence_indices": {
                _oid_text(oid): index for oid, index in sorted(self._sequence_indices.items())
            },
        }

    def _state_hash(self) -> str:
        return hashlib.sha256(_canonical_json(self._state_payload())).hexdigest()

    def _load_state(self) -> bool:
        assert self._state_path is not None
        if not self._state_path.exists():
            return False
        try:
            payload = json.loads(self._state_path.read_text(encoding="utf-8"))
            if payload.get("definition_sha256") != self._definition_sha256:
                raise SnmpAgentError(
                    "SNMP_AGENT_STATE_FIXTURE_MISMATCH",
                    "persisted state does not match the exact fixture definition",
                )
            persisted_entries = {
                parse_oid(oid): _value_from_payload(value)
                for oid, value in payload["entries"].items()
            }
            persisted_indices = {
                parse_oid(oid): int(index) for oid, index in payload["sequence_indices"].items()
            }
        except SnmpAgentError:
            raise
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as cause:
            raise SnmpAgentError(
                "SNMP_AGENT_STATE_INVALID",
                "persisted SNMP agent state is invalid",
            ) from cause
        if set(persisted_entries) != set(self._entries) or set(persisted_indices) != set(
            self._sequence_indices
        ):
            raise SnmpAgentError(
                "SNMP_AGENT_STATE_INVALID",
                "persisted SNMP agent state has a different OID set",
            )
        for oid, index in persisted_indices.items():
            sequence = self._fixtures[oid].sequence
            if not 0 <= index < len(sequence):
                raise SnmpAgentError(
                    "SNMP_AGENT_STATE_INVALID",
                    "persisted sequence cursor is outside the fixture",
                )
        self._entries = persisted_entries
        self._sequence_indices = persisted_indices
        return True

    def _persist_state(self) -> None:
        if self._restart_state_policy != "persist" or self._state_path is None:
            return
        self._state_path.parent.mkdir(parents=True, exist_ok=True)
        temporary_path = self._state_path.with_suffix(self._state_path.suffix + ".tmp")
        temporary_path.write_bytes(_canonical_json(self._state_payload()))
        temporary_path.replace(self._state_path)

    def _connection_lost(self) -> None:
        self._closed.set()


class _AgentProtocol(asyncio.DatagramProtocol):
    def __init__(self, agent: SnmpV1V2Agent) -> None:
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


def _oid_text(oid: tuple[int, ...]) -> str:
    return ".".join(str(arc) for arc in oid)


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode()


def _value_from_payload(payload: object) -> SnmpValue:
    if not isinstance(payload, dict):
        raise TypeError("SNMP persisted value must be an object")
    type_name = payload["type"]
    tag = payload["tag"]
    raw = base64.b64decode(payload["raw_base64"], validate=True)
    value = payload["value"]
    if tag == 0x06 and isinstance(value, str):
        value = parse_oid(value)
    elif tag in {0x04, 0x44}:
        value = raw
    return SnmpValue(
        type_name=type_name,
        tag=tag,
        value=value,
        raw=raw,
        display=payload["display"],
        exception=payload["exception"],
    )
