"""Signed, bounded RFC 5176 CoA/Disconnect originator (no receiver role)."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import math
import random
import socket
import struct
import time
from dataclasses import asdict, dataclass, replace
from enum import Enum

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from netverify.security import SecretValue

from .codec import (
    MESSAGE_AUTHENTICATOR,
    RadiusAuthenticatorStatus,
    RadiusCode,
    RadiusCodecError,
    RadiusPacket,
    calculate_message_authenticator,
    calculate_request_authenticator,
    calculate_response_authenticator,
    decode_packet,
    encode_attribute,
    encode_request,
    encode_vendor_attribute,
    verify_message_authenticator,
    verify_request_authenticator,
)
from .policy import RadiusDictionaryEntry, RadiusDictionaryMetadata

_SAFETY_CLASSES = ("AAA_DECISION", "LEGACY_PROTOCOL", "TEST_TRAFFIC")
_SESSION_SELECTOR_TYPES = frozenset({1, 4, 5, 8, 30, 31, 32, 44, 50, 87})


class RadiusCoaError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


class RadiusCoaAction(str, Enum):
    COA = "coa"
    DISCONNECT = "disconnect"


class RadiusCoaRequestIntent(str, Enum):
    INITIAL = "initial"
    DUPLICATE = "duplicate"
    REPLAY = "replay"


class RadiusCoaDisposition(str, Enum):
    RESPONSE_ACCEPTED = "response_accepted"
    RESPONSE_SILENTLY_DISCARDED = "response_silently_discarded"
    REPLAY_RESPONSE_SILENTLY_DISCARDED = "replay_response_silently_discarded"
    TIMEOUT = "timeout"


@dataclass(frozen=True, slots=True)
class RadiusCoaAttribute:
    name: str
    value: str | int | bytes

    def __post_init__(self) -> None:
        _required_text(self.name, "RADIUS CoA dictionary attribute name")
        if not isinstance(self.value, str | int | bytes) or isinstance(self.value, bool):
            raise TypeError("RADIUS CoA attribute value must be str, int, or bytes")

    @property
    def value_sha256(self) -> str:
        if isinstance(self.value, str):
            raw = self.value.encode("utf-8")
        elif isinstance(self.value, int):
            raw = struct.pack("!q", self.value)
        else:
            raw = self.value
        return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True, slots=True)
class RadiusCoaRequest:
    request_id: str
    action: RadiusCoaAction
    attributes: tuple[RadiusCoaAttribute, ...]
    duplicate_count: int = 0
    replay_count: int = 0

    def __post_init__(self) -> None:
        _required_text(self.request_id, "RADIUS CoA request ID")
        if not isinstance(self.action, RadiusCoaAction):
            raise TypeError("RADIUS CoA action must be typed")
        if not self.attributes:
            raise ValueError("RADIUS CoA request requires session selector attributes")
        for value, label in (
            (self.duplicate_count, "duplicate"),
            (self.replay_count, "replay"),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 16:
                raise ValueError(f"RADIUS CoA {label} count must be between 0 and 16")


@dataclass(frozen=True, slots=True)
class RadiusCoaPlan:
    seed: int
    requests_per_second: float
    requests: tuple[RadiusCoaRequest, ...]

    def __post_init__(self) -> None:
        if isinstance(self.seed, bool) or not isinstance(self.seed, int):
            raise TypeError("RADIUS CoA seed must be an integer")
        if (
            isinstance(self.requests_per_second, bool)
            or not isinstance(self.requests_per_second, int | float)
            or not math.isfinite(self.requests_per_second)
            or self.requests_per_second <= 0
        ):
            raise ValueError("RADIUS CoA rate must be finite and positive")
        if not self.requests or len(self.requests) > 256:
            raise ValueError("RADIUS CoA plan requires 1..256 requests")
        if len({item.request_id for item in self.requests}) != len(self.requests):
            raise ValueError("RADIUS CoA request IDs must be unique")

    @property
    def manifest(self) -> dict[str, object]:
        return {
            "requests": [
                {
                    "action": item.action.value,
                    "attributes": [
                        {"name": attribute.name, "value_sha256": attribute.value_sha256}
                        for attribute in item.attributes
                    ],
                    "duplicate_count": item.duplicate_count,
                    "replay_count": item.replay_count,
                    "request_id": item.request_id,
                }
                for item in self.requests
            ],
            "requests_per_second": self.requests_per_second,
            "seed": self.seed,
            "type": "netverify.radius.coa-plan.v1",
        }

    @property
    def plan_sha256(self) -> str:
        return _json_hash(self.manifest)


@dataclass(frozen=True, slots=True)
class RadiusCoaSafetyPolicy:
    policy_id: str
    destination_host: str
    destination_port: int
    destination_cidrs: tuple[str, ...]
    local_host: str
    secret_policy_id: str
    dictionary_sha256: str
    plan_sha256: str
    aaa_policy_sha256: str
    fail_mode_intent: str
    allowed_actions: tuple[str, ...]
    safety_classes: tuple[str, ...]
    max_packets: int
    max_requests_per_second: float
    max_duration_seconds: float
    max_response_bytes: int
    max_retries: int
    lease_id: str
    issued_at_ns: int
    expires_at_ns: int
    explicit_opt_in: bool
    warning_acknowledged: bool
    signature: bytes

    def __post_init__(self) -> None:
        for value, label in (
            (self.policy_id, "policy ID"),
            (self.secret_policy_id, "secret policy ID"),
            (self.lease_id, "lease ID"),
        ):
            _required_text(value, f"RADIUS CoA {label}")
        destination = ipaddress.ip_address(self.destination_host)
        local = ipaddress.ip_address(self.local_host)
        networks = tuple(
            ipaddress.ip_network(item, strict=False) for item in self.destination_cidrs
        )
        if (
            destination.version != local.version
            or destination.is_unspecified
            or destination.is_multicast
            or local.is_unspecified
            or not 1 <= self.destination_port <= 65535
        ):
            raise ValueError("RADIUS CoA endpoint is invalid")
        if not networks or tuple(str(item) for item in networks) != self.destination_cidrs:
            raise ValueError("RADIUS CoA destination CIDRs must be canonical")
        if any(item.version != destination.version for item in networks) or not any(
            destination in item for item in networks
        ):
            raise ValueError("RADIUS CoA destination is outside signed CIDRs")
        for value, label in (
            (self.dictionary_sha256, "dictionary hash"),
            (self.plan_sha256, "plan hash"),
            (self.aaa_policy_sha256, "AAA policy hash"),
        ):
            _sha256(value, f"RADIUS CoA {label}")
        if self.fail_mode_intent != "fail_closed":
            raise ValueError("RADIUS CoA originator requires fail_closed intent")
        if (
            not self.allowed_actions
            or tuple(sorted(set(self.allowed_actions))) != self.allowed_actions
        ):
            raise ValueError("RADIUS CoA allowed actions must be sorted and unique")
        if any(
            item not in {action.value for action in RadiusCoaAction}
            for item in self.allowed_actions
        ):
            raise ValueError("RADIUS CoA allowed action is unknown")
        if tuple(sorted(self.safety_classes)) != _SAFETY_CLASSES:
            raise ValueError("RADIUS CoA requires AAA_DECISION, LEGACY_PROTOCOL, and TEST_TRAFFIC")
        if self.max_packets <= 0 or self.max_response_bytes <= 0:
            raise ValueError("RADIUS CoA packet/response limits must be positive")
        if self.max_response_bytes > 4095 or not 0 <= self.max_retries <= 16:
            raise ValueError("RADIUS CoA response/retry limit is invalid")
        for value in (self.max_requests_per_second, self.max_duration_seconds):
            if not isinstance(value, int | float) or not math.isfinite(value) or value <= 0:
                raise ValueError("RADIUS CoA rate/duration limit is invalid")
        if self.issued_at_ns < 0 or self.expires_at_ns <= self.issued_at_ns:
            raise ValueError("RADIUS CoA safety lease is invalid")
        if self.explicit_opt_in is not True or self.warning_acknowledged is not True:
            raise ValueError("RADIUS CoA legacy mutation requires explicit warning opt-in")
        if not isinstance(self.signature, bytes) or len(self.signature) != 64:
            raise ValueError("RADIUS CoA safety signature must be Ed25519")

    def canonical_bytes(self) -> bytes:
        payload = asdict(self)
        payload.pop("signature")
        payload["allowed_actions"] = list(self.allowed_actions)
        payload["destination_cidrs"] = list(self.destination_cidrs)
        payload["safety_classes"] = list(self.safety_classes)
        return _json_bytes(payload)


def sign_radius_coa_safety_policy(
    *, private_key: Ed25519PrivateKey, **values: object
) -> RadiusCoaSafetyPolicy:
    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError("RADIUS CoA safety signer must be Ed25519")
    unsigned = RadiusCoaSafetyPolicy(
        **values,
        safety_classes=_SAFETY_CLASSES,
        explicit_opt_in=True,
        warning_acknowledged=True,
        signature=bytes(64),
    )
    return replace(unsigned, signature=private_key.sign(unsigned.canonical_bytes()))


@dataclass(frozen=True, slots=True)
class RadiusCoaConfig:
    destination_host: str
    destination_port: int
    local_host: str
    secret_policy_id: str
    secret_reference: str
    shared_secret: SecretValue
    dictionary: RadiusDictionaryMetadata
    aaa_policy_sha256: str
    response_timeout_seconds: float = 1.0
    inbox_packets: int = 64

    def __post_init__(self) -> None:
        destination = ipaddress.ip_address(self.destination_host)
        local = ipaddress.ip_address(self.local_host)
        if destination.version != local.version or local.is_unspecified:
            raise ValueError("RADIUS CoA requires exact same-family local address")
        if not 1 <= self.destination_port <= 65535:
            raise ValueError("RADIUS CoA destination port is invalid")
        _required_text(self.secret_policy_id, "RADIUS CoA secret policy ID")
        _required_text(self.secret_reference, "RADIUS CoA secret reference")
        if not isinstance(self.shared_secret, SecretValue):
            raise TypeError("RADIUS CoA shared secret must be SecretValue")
        if not isinstance(self.dictionary, RadiusDictionaryMetadata):
            raise TypeError("RADIUS CoA dictionary metadata is required")
        _sha256(self.aaa_policy_sha256, "RADIUS CoA AAA policy hash")
        if (
            not math.isfinite(self.response_timeout_seconds)
            or not 0 < self.response_timeout_seconds <= 60
        ):
            raise ValueError("RADIUS CoA response timeout is outside bounds")
        if not 1 <= self.inbox_packets <= 4096:
            raise ValueError("RADIUS CoA inbox bound is invalid")


@dataclass(frozen=True, slots=True)
class RadiusPreparedCoaRequest:
    index: int
    request_id: str
    action: RadiusCoaAction
    identifier: int
    planned_offset_ns: int

    @property
    def deterministic_key(self) -> str:
        return _json_hash(
            {
                "action": self.action.value,
                "identifier": self.identifier,
                "index": self.index,
                "planned_offset_ns": self.planned_offset_ns,
                "request_id": self.request_id,
            }
        )


@dataclass(frozen=True, slots=True)
class RadiusCoaResponseValidation:
    accepted: bool
    code: RadiusCode | None
    response_authenticator_status: RadiusAuthenticatorStatus
    message_authenticator_status: RadiusAuthenticatorStatus
    error_cause: int | None
    reason: str


@dataclass(frozen=True, slots=True)
class RadiusCoaPacketLedger:
    workflow_index: int
    request_id: str
    action: str
    request_intent: RadiusCoaRequestIntent
    request_ordinal: int
    attempt: int
    identifier: int
    request_code: str
    response_code: str | None
    disposition: RadiusCoaDisposition
    validation_reason: str
    response_authenticator_status: RadiusAuthenticatorStatus
    message_authenticator_status: RadiusAuthenticatorStatus
    error_cause: int | None
    request_sha256: str
    response_sha256: str | None
    request_bytes: int
    response_bytes: int
    logical_pending_key: str
    actual_sent_ns: int
    actual_observed_ns: int
    absolute_attempt_deadline_ns: int
    plan_sha256: str
    dictionary_sha256: str

    @property
    def result_key(self) -> str:
        payload = asdict(self)
        payload["disposition"] = self.disposition.value
        payload["message_authenticator_status"] = self.message_authenticator_status.value
        payload["request_intent"] = self.request_intent.value
        payload["response_authenticator_status"] = self.response_authenticator_status.value
        return _json_hash(payload)


@dataclass(frozen=True, slots=True)
class RadiusCoaWorkflowResult:
    prepared: RadiusPreparedCoaRequest
    status: str
    response_code: str | None
    error_cause: int | None
    packet_ledgers: tuple[RadiusCoaPacketLedger, ...]

    @property
    def deterministic_key(self) -> str:
        return _json_hash(
            {
                "error_cause": self.error_cause,
                "ledger_keys": [item.result_key for item in self.packet_ledgers],
                "prepared_key": self.prepared.deterministic_key,
                "response_code": self.response_code,
                "status": self.status,
            }
        )


@dataclass(frozen=True, slots=True)
class RadiusCoaResult:
    plan_sha256: str
    policy_id: str
    lease_id: str
    destination: tuple[str, int]
    local_endpoint: tuple[str, int]
    workflows: tuple[RadiusCoaWorkflowResult, ...]
    started_ns: int
    completed_ns: int

    @property
    def deterministic_key(self) -> str:
        return _json_hash(
            {
                "destination": self.destination,
                "lease_id": self.lease_id,
                "plan_sha256": self.plan_sha256,
                "policy_id": self.policy_id,
                "workflow_keys": [item.deterministic_key for item in self.workflows],
            }
        )


class _RadiusCoaProtocol(asyncio.DatagramProtocol):
    def __init__(self, inbox_packets: int, clock_ns: object) -> None:
        self.queue: asyncio.Queue[tuple[bytes, tuple[str, int], int]] = asyncio.Queue(
            maxsize=inbox_packets
        )
        self.clock_ns = clock_ns
        self.dropped = 0

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        try:
            self.queue.put_nowait((bytes(data), (str(addr[0]), int(addr[1])), int(self.clock_ns())))
        except asyncio.QueueFull:
            self.dropped += 1


class RadiusCoaOriginator:
    """Bounded Dynamic Authorization sender. This class never binds a service listener."""

    protocol_security = "RADIUS/UDP RFC 5176 legacy MD5/HMAC-MD5"

    def __init__(
        self,
        config: RadiusCoaConfig,
        safety_policy: RadiusCoaSafetyPolicy,
        policy_public_key: Ed25519PublicKey,
        *,
        clock_ns: object = time.time_ns,
    ) -> None:
        if not callable(clock_ns):
            raise TypeError("RADIUS CoA clock must be callable")
        self.config = config
        self.safety_policy = safety_policy
        self.policy_public_key = policy_public_key
        self._clock_ns = clock_ns
        self._sent_packets = 0
        self._next_send_time = 0.0
        self._accepted_response_hashes: set[str] = set()

    def prepare(self, plan: RadiusCoaPlan) -> tuple[RadiusPreparedCoaRequest, ...]:
        self._validate_plan_shape(plan)
        generator = random.Random(plan.seed)
        first_identifier = generator.randrange(256)
        return tuple(
            RadiusPreparedCoaRequest(
                index=index,
                request_id=request.request_id,
                action=request.action,
                identifier=(first_identifier + index) % 256,
                planned_offset_ns=round(index * 1_000_000_000 / plan.requests_per_second),
            )
            for index, request in enumerate(plan.requests)
        )

    async def run(self, plan: RadiusCoaPlan) -> RadiusCoaResult:
        prepared = self.prepare(plan)
        self._validate_policy(plan)
        started_ns = int(self._clock_ns())
        loop = asyncio.get_running_loop()
        protocol = _RadiusCoaProtocol(self.config.inbox_packets, self._clock_ns)
        family = (
            socket.AF_INET
            if ipaddress.ip_address(self.config.destination_host).version == 4
            else socket.AF_INET6
        )
        transport, _ = await loop.create_datagram_endpoint(
            lambda: protocol,
            local_addr=(self.config.local_host, 0),
            family=family,
        )
        host, port = transport.get_extra_info("sockname")[:2]
        run_start = loop.time()
        run_deadline = run_start + self.safety_policy.max_duration_seconds
        self._sent_packets = 0
        self._next_send_time = run_start
        self._accepted_response_hashes.clear()
        results: list[RadiusCoaWorkflowResult] = []
        try:
            for item in prepared:
                delay = run_start + item.planned_offset_ns / 1_000_000_000 - loop.time()
                if delay > 0:
                    await asyncio.sleep(delay)
                if loop.time() >= run_deadline:
                    raise RadiusCoaError("radius_coa_deadline", "RADIUS CoA deadline exceeded")
                request = plan.requests[item.index]
                packet = self._build_packet(request, identifier=item.identifier)
                results.append(
                    await self._run_request(
                        plan,
                        item,
                        request,
                        packet,
                        transport,
                        protocol,
                        run_deadline,
                    )
                )
        finally:
            transport.close()
            await asyncio.sleep(0)
        return RadiusCoaResult(
            plan_sha256=plan.plan_sha256,
            policy_id=self.safety_policy.policy_id,
            lease_id=self.safety_policy.lease_id,
            destination=(self.config.destination_host, self.config.destination_port),
            local_endpoint=(str(ipaddress.ip_address(host)), int(port)),
            workflows=tuple(results),
            started_ns=started_ns,
            completed_ns=int(self._clock_ns()),
        )

    async def _run_request(
        self,
        plan: RadiusCoaPlan,
        prepared: RadiusPreparedCoaRequest,
        request: RadiusCoaRequest,
        packet: bytes,
        transport: asyncio.DatagramTransport,
        protocol: _RadiusCoaProtocol,
        run_deadline: float,
    ) -> RadiusCoaWorkflowResult:
        response, ledgers = await self._exchange(
            plan,
            prepared,
            packet,
            RadiusCoaRequestIntent.INITIAL,
            0,
            transport,
            protocol,
            run_deadline,
        )
        all_ledgers = list(ledgers)
        if response is None:
            return RadiusCoaWorkflowResult(
                prepared,
                "timeout_uncertain",
                None,
                None,
                tuple(all_ledgers),
            )
        for intent, count in (
            (RadiusCoaRequestIntent.DUPLICATE, request.duplicate_count),
            (RadiusCoaRequestIntent.REPLAY, request.replay_count),
        ):
            for ordinal in range(1, count + 1):
                repeated, repeated_ledgers = await self._exchange(
                    plan,
                    prepared,
                    packet,
                    intent,
                    ordinal,
                    transport,
                    protocol,
                    run_deadline,
                )
                all_ledgers.extend(repeated_ledgers)
                if repeated is None:
                    return RadiusCoaWorkflowResult(
                        prepared,
                        f"{intent.value}_timeout_uncertain",
                        None,
                        None,
                        tuple(all_ledgers),
                    )
                if repeated != response:
                    return RadiusCoaWorkflowResult(
                        prepared,
                        f"{intent.value}_response_mismatch",
                        decode_packet(repeated).code.name.lower(),
                        _error_cause(decode_packet(repeated)),
                        tuple(all_ledgers),
                    )
        parsed = decode_packet(response)
        return RadiusCoaWorkflowResult(
            prepared,
            "ack" if parsed.code in {RadiusCode.COA_ACK, RadiusCode.DISCONNECT_ACK} else "nak",
            parsed.code.name.lower(),
            _error_cause(parsed),
            tuple(all_ledgers),
        )

    async def _exchange(
        self,
        plan: RadiusCoaPlan,
        prepared: RadiusPreparedCoaRequest,
        request: bytes,
        intent: RadiusCoaRequestIntent,
        ordinal: int,
        transport: asyncio.DatagramTransport,
        protocol: _RadiusCoaProtocol,
        run_deadline: float,
    ) -> tuple[bytes | None, tuple[RadiusCoaPacketLedger, ...]]:
        loop = asyncio.get_running_loop()
        request_packet = decode_packet(request)
        logical_key = _json_hash(
            {
                "action": prepared.action.value,
                "identifier": request_packet.identifier,
                "request_authenticator": request_packet.authenticator.hex(),
                "request_id": prepared.request_id,
                "workflow": prepared.index,
            }
        )
        destination = (self.config.destination_host, self.config.destination_port)
        ledgers: list[RadiusCoaPacketLedger] = []
        for attempt in range(1, self.safety_policy.max_retries + 2):
            if loop.time() >= run_deadline:
                raise RadiusCoaError("radius_coa_deadline", "RADIUS CoA deadline exceeded")
            self._sent_packets += 1
            if self._sent_packets > self.safety_policy.max_packets:
                raise RadiusCoaError("radius_coa_packet_limit", "RADIUS CoA packet limit exceeded")
            send_at = max(loop.time(), self._next_send_time)
            if send_at >= run_deadline:
                raise RadiusCoaError("radius_coa_deadline", "RADIUS CoA deadline exceeded")
            if send_at > loop.time():
                await asyncio.sleep(send_at - loop.time())
            self._next_send_time = send_at + 1.0 / self.safety_policy.max_requests_per_second
            sent_ns = int(self._clock_ns())
            attempt_deadline = min(loop.time() + self.config.response_timeout_seconds, run_deadline)
            absolute_deadline_ns = sent_ns + max(
                0, round((attempt_deadline - loop.time()) * 1_000_000_000)
            )
            transport.sendto(request, destination)
            while True:
                remaining = attempt_deadline - loop.time()
                if remaining <= 0:
                    ledgers.append(
                        self._ledger(
                            plan,
                            prepared,
                            request_packet,
                            request,
                            None,
                            intent,
                            ordinal,
                            attempt,
                            RadiusCoaDisposition.TIMEOUT,
                            "timeout",
                            RadiusAuthenticatorStatus.NOT_PRESENT,
                            RadiusAuthenticatorStatus.NOT_PRESENT,
                            None,
                            sent_ns,
                            int(self._clock_ns()),
                            absolute_deadline_ns,
                            logical_key,
                        )
                    )
                    break
                try:
                    response, endpoint, observed_ns = await asyncio.wait_for(
                        protocol.queue.get(), timeout=remaining
                    )
                except TimeoutError:
                    ledgers.append(
                        self._ledger(
                            plan,
                            prepared,
                            request_packet,
                            request,
                            None,
                            intent,
                            ordinal,
                            attempt,
                            RadiusCoaDisposition.TIMEOUT,
                            "timeout",
                            RadiusAuthenticatorStatus.NOT_PRESENT,
                            RadiusAuthenticatorStatus.NOT_PRESENT,
                            None,
                            sent_ns,
                            int(self._clock_ns()),
                            absolute_deadline_ns,
                            logical_key,
                        )
                    )
                    break
                if endpoint != destination:
                    validation = RadiusCoaResponseValidation(
                        False,
                        None,
                        RadiusAuthenticatorStatus.NOT_PRESENT,
                        RadiusAuthenticatorStatus.NOT_PRESENT,
                        None,
                        "source_endpoint",
                    )
                elif len(response) > self.safety_policy.max_response_bytes:
                    validation = RadiusCoaResponseValidation(
                        False,
                        None,
                        RadiusAuthenticatorStatus.INVALID,
                        RadiusAuthenticatorStatus.NOT_PRESENT,
                        None,
                        "response_size",
                    )
                else:
                    validation = validate_radius_coa_response(
                        response, request_packet, self.config.shared_secret
                    )
                response_hash = hashlib.sha256(response).hexdigest()
                replayed_response = (
                    not validation.accepted and response_hash in self._accepted_response_hashes
                )
                disposition = (
                    RadiusCoaDisposition.RESPONSE_ACCEPTED
                    if validation.accepted
                    else RadiusCoaDisposition.REPLAY_RESPONSE_SILENTLY_DISCARDED
                    if replayed_response
                    else RadiusCoaDisposition.RESPONSE_SILENTLY_DISCARDED
                )
                ledgers.append(
                    self._ledger(
                        plan,
                        prepared,
                        request_packet,
                        request,
                        response,
                        intent,
                        ordinal,
                        attempt,
                        disposition,
                        "replayed_response" if replayed_response else validation.reason,
                        validation.response_authenticator_status,
                        validation.message_authenticator_status,
                        validation.error_cause,
                        sent_ns,
                        observed_ns,
                        absolute_deadline_ns,
                        logical_key,
                    )
                )
                if validation.accepted:
                    self._accepted_response_hashes.add(response_hash)
                    return response, tuple(ledgers)
                # Invalid/replayed responses retain the same attempt and absolute deadline.
            if attempt > self.safety_policy.max_retries:
                return None, tuple(ledgers)
        raise AssertionError("unreachable")

    def _build_packet(self, request: RadiusCoaRequest, *, identifier: int) -> bytes:
        entries = {item.name: item for item in self.config.dictionary.entries}
        attributes = [encode_attribute(MESSAGE_AUTHENTICATOR, bytes(16))]
        selector_present = False
        for attribute in request.attributes:
            entry = entries.get(attribute.name)
            if entry is None:
                raise RadiusCoaError(
                    "radius_coa_dictionary", f"dictionary attribute is unknown: {attribute.name}"
                )
            if entry.attribute_type == MESSAGE_AUTHENTICATOR:
                raise RadiusCoaError(
                    "radius_coa_reserved_attribute",
                    "Message-Authenticator is managed by originator",
                )
            value = _encode_dictionary_value(entry, attribute.value)
            if entry.attribute_type == 26:
                assert entry.vendor_id is not None and entry.vendor_type is not None
                attributes.append(
                    encode_vendor_attribute(entry.vendor_id, entry.vendor_type, value)
                )
            else:
                attributes.append(encode_attribute(entry.attribute_type, value))
            selector_present = selector_present or entry.attribute_type in _SESSION_SELECTOR_TYPES
        if not selector_present:
            raise RadiusCoaError(
                "radius_coa_session_selector", "CoA/Disconnect request lacks a session selector AVP"
            )
        code = (
            RadiusCode.COA_REQUEST
            if request.action is RadiusCoaAction.COA
            else RadiusCode.DISCONNECT_REQUEST
        )
        packet = encode_request(code, identifier, bytes(16), tuple(attributes))
        digest = calculate_message_authenticator(
            packet, self.config.shared_secret, zero_packet_authenticator=True
        )
        packet = _insert_message_authenticator(packet, digest)
        authenticator = calculate_request_authenticator(packet, self.config.shared_secret)
        packet = packet[:4] + authenticator + packet[20:]
        if (
            verify_request_authenticator(packet, self.config.shared_secret)
            is not RadiusAuthenticatorStatus.VALID
            or verify_message_authenticator(
                packet,
                self.config.shared_secret,
                zero_packet_authenticator=True,
                required=True,
            )
            is not RadiusAuthenticatorStatus.VALID
        ):
            raise AssertionError("generated RADIUS CoA authenticator is invalid")
        return packet

    def _validate_plan_shape(self, plan: RadiusCoaPlan) -> None:
        if plan.requests_per_second > self.safety_policy.max_requests_per_second:
            raise RadiusCoaError("radius_coa_rate", "request rate exceeds signed policy")
        planned_duration = (len(plan.requests) - 1) / plan.requests_per_second
        if planned_duration > self.safety_policy.max_duration_seconds:
            raise RadiusCoaError("radius_coa_duration", "planned duration exceeds signed policy")
        estimated_packets = sum(
            (1 + item.duplicate_count + item.replay_count) * (1 + self.safety_policy.max_retries)
            for item in plan.requests
        )
        if estimated_packets > self.safety_policy.max_packets:
            raise RadiusCoaError(
                "radius_coa_packet_limit", "worst-case request/retry count exceeds signed limit"
            )

    def _validate_policy(self, plan: RadiusCoaPlan) -> None:
        policy = self.safety_policy
        now_ns = int(self._clock_ns())
        if not policy.issued_at_ns <= now_ns < policy.expires_at_ns:
            raise RadiusCoaError("radius_coa_policy_expired", "RADIUS CoA safety lease is expired")
        if (policy.destination_host, policy.destination_port, policy.local_host) != (
            self.config.destination_host,
            self.config.destination_port,
            self.config.local_host,
        ):
            raise RadiusCoaError("radius_coa_endpoint", "endpoint differs from signed policy")
        if policy.secret_policy_id != self.config.secret_policy_id:
            raise RadiusCoaError(
                "radius_coa_secret_policy", "secret policy differs from signed policy"
            )
        if policy.dictionary_sha256 != self.config.dictionary.profile_sha256:
            raise RadiusCoaError("radius_coa_dictionary", "dictionary differs from signed policy")
        if policy.plan_sha256 != plan.plan_sha256:
            raise RadiusCoaError("radius_coa_plan", "plan differs from signed policy")
        if policy.aaa_policy_sha256 != self.config.aaa_policy_sha256:
            raise RadiusCoaError("radius_coa_aaa_policy", "AAA policy differs from signed policy")
        actions = tuple(sorted({item.action.value for item in plan.requests}))
        if actions != policy.allowed_actions:
            raise RadiusCoaError("radius_coa_action", "plan actions differ from signed policy")
        try:
            self.policy_public_key.verify(policy.signature, policy.canonical_bytes())
        except InvalidSignature as cause:
            raise RadiusCoaError(
                "radius_coa_policy_signature", "safety policy signature is invalid"
            ) from cause
        self._validate_plan_shape(plan)

    def _ledger(
        self,
        plan: RadiusCoaPlan,
        prepared: RadiusPreparedCoaRequest,
        request_packet: RadiusPacket,
        request: bytes,
        response: bytes | None,
        intent: RadiusCoaRequestIntent,
        ordinal: int,
        attempt: int,
        disposition: RadiusCoaDisposition,
        reason: str,
        ra_status: RadiusAuthenticatorStatus,
        ma_status: RadiusAuthenticatorStatus,
        error_cause: int | None,
        sent_ns: int,
        observed_ns: int,
        absolute_deadline_ns: int,
        logical_key: str,
    ) -> RadiusCoaPacketLedger:
        response_code: str | None = None
        if response is not None:
            try:
                response_code = decode_packet(response).code.name.lower()
            except RadiusCodecError:
                pass
        return RadiusCoaPacketLedger(
            workflow_index=prepared.index,
            request_id=prepared.request_id,
            action=prepared.action.value,
            request_intent=intent,
            request_ordinal=ordinal,
            attempt=attempt,
            identifier=request_packet.identifier,
            request_code=request_packet.code.name.lower(),
            response_code=response_code,
            disposition=disposition,
            validation_reason=reason,
            response_authenticator_status=ra_status,
            message_authenticator_status=ma_status,
            error_cause=error_cause,
            request_sha256=hashlib.sha256(request).hexdigest(),
            response_sha256=None if response is None else hashlib.sha256(response).hexdigest(),
            request_bytes=len(request),
            response_bytes=0 if response is None else len(response),
            logical_pending_key=logical_key,
            actual_sent_ns=sent_ns,
            actual_observed_ns=observed_ns,
            absolute_attempt_deadline_ns=absolute_deadline_ns,
            plan_sha256=plan.plan_sha256,
            dictionary_sha256=self.config.dictionary.profile_sha256,
        )


def validate_radius_coa_response(
    response: bytes,
    request: RadiusPacket,
    shared_secret: SecretValue,
) -> RadiusCoaResponseValidation:
    """Correlate RFC 5176 response code/ID, then validate RA and MA."""

    try:
        packet = decode_packet(response)
    except RadiusCodecError:
        return RadiusCoaResponseValidation(
            False,
            None,
            RadiusAuthenticatorStatus.INVALID,
            RadiusAuthenticatorStatus.NOT_PRESENT,
            None,
            "malformed_response",
        )
    expected_codes = (
        {RadiusCode.COA_ACK, RadiusCode.COA_NAK}
        if request.code is RadiusCode.COA_REQUEST
        else {RadiusCode.DISCONNECT_ACK, RadiusCode.DISCONNECT_NAK}
        if request.code is RadiusCode.DISCONNECT_REQUEST
        else set()
    )
    if packet.identifier != request.identifier or packet.code not in expected_codes:
        return RadiusCoaResponseValidation(
            False,
            packet.code,
            RadiusAuthenticatorStatus.INVALID,
            RadiusAuthenticatorStatus.NOT_PRESENT,
            None,
            "response_correlation",
        )
    expected_ra = calculate_response_authenticator(packet.raw, request.authenticator, shared_secret)
    if not hmac.compare_digest(expected_ra, packet.authenticator):
        return RadiusCoaResponseValidation(
            False,
            packet.code,
            RadiusAuthenticatorStatus.INVALID,
            RadiusAuthenticatorStatus.NOT_PRESENT,
            None,
            "response_authenticator",
        )
    ma_status = verify_message_authenticator(
        packet.raw,
        shared_secret,
        request_authenticator=request.authenticator,
        required=True,
    )
    if ma_status is not RadiusAuthenticatorStatus.VALID:
        return RadiusCoaResponseValidation(
            False,
            packet.code,
            RadiusAuthenticatorStatus.VALID,
            ma_status,
            None,
            "message_authenticator",
        )
    try:
        error_cause = _error_cause(packet)
    except RadiusCoaError:
        return RadiusCoaResponseValidation(
            False,
            packet.code,
            RadiusAuthenticatorStatus.VALID,
            RadiusAuthenticatorStatus.VALID,
            None,
            "error_cause",
        )
    return RadiusCoaResponseValidation(
        True,
        packet.code,
        RadiusAuthenticatorStatus.VALID,
        RadiusAuthenticatorStatus.VALID,
        error_cause,
        "valid",
    )


def _error_cause(packet: RadiusPacket) -> int | None:
    values = packet.values(101)
    if not values:
        return None
    if len(values) != 1 or len(values[0]) != 4:
        raise RadiusCoaError("radius_coa_error_cause", "Error-Cause must be one uint32 AVP")
    return struct.unpack("!I", values[0])[0]


def _insert_message_authenticator(packet: bytes, digest: bytes) -> bytes:
    parsed = decode_packet(packet)
    mutable = bytearray(parsed.raw)
    cursor = 20
    found = False
    for attribute in parsed.attributes:
        if attribute.type == MESSAGE_AUTHENTICATOR:
            if found or len(attribute.value) != 16:
                raise RadiusCoaError(
                    "radius_coa_message_authenticator",
                    "generated packet requires one Message-Authenticator",
                )
            mutable[cursor + 2 : cursor + 18] = digest
            found = True
        cursor += len(attribute.raw)
    if not found:
        raise RadiusCoaError(
            "radius_coa_message_authenticator", "generated packet lacks Message-Authenticator"
        )
    return bytes(mutable)


def _encode_dictionary_value(entry: RadiusDictionaryEntry, value: str | int | bytes) -> bytes:
    if entry.value_kind == "text":
        if not isinstance(value, str):
            raise RadiusCoaError("radius_coa_dictionary_type", f"{entry.name} requires text")
        return value.encode("utf-8")
    if entry.value_kind == "integer":
        if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 0xFFFFFFFF:
            raise RadiusCoaError("radius_coa_dictionary_type", f"{entry.name} requires uint32")
        return struct.pack("!I", value)
    if entry.value_kind == "ipv4":
        if not isinstance(value, str):
            raise RadiusCoaError("radius_coa_dictionary_type", f"{entry.name} requires IPv4 text")
        address = ipaddress.ip_address(value)
        if address.version != 4:
            raise RadiusCoaError("radius_coa_dictionary_type", f"{entry.name} requires IPv4")
        return address.packed
    if entry.value_kind in {"bytes", "vsa"}:
        if not isinstance(value, bytes):
            raise RadiusCoaError("radius_coa_dictionary_type", f"{entry.name} requires bytes")
        return value
    raise RadiusCoaError(
        "radius_coa_dictionary_type", f"unsupported dictionary kind: {entry.value_kind}"
    )


def _required_text(value: str, label: str) -> None:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError(f"{label} is required")


def _sha256(value: str, label: str) -> None:
    if len(value) != 64 or any(item not in "0123456789abcdef" for item in value):
        raise ValueError(f"{label} must be lowercase SHA-256")


def _json_bytes(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _json_hash(value: object) -> str:
    return hashlib.sha256(_json_bytes(value)).hexdigest()
