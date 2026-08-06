"""Deterministic, policy-gated RADIUS NAS traffic generator."""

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
    calculate_accounting_request_authenticator,
    calculate_message_authenticator,
    calculate_response_authenticator,
    decode_packet,
    encode_attribute,
    encode_request,
    encode_user_password,
    encode_vendor_attribute,
    verify_message_authenticator,
)
from .policy import RadiusDictionaryEntry, RadiusDictionaryMetadata, RadiusStrictDraftApproval

_SAFETY_CLASSES = ("LEGACY_PROTOCOL", "TEST_TRAFFIC")
_RESERVED_ACCESS_TYPES = frozenset({1, 2, 3, 6, 24, 32, 60, 79, 80})
_RESERVED_ACCOUNTING_TYPES = frozenset({1, 40, 44, 80})
_ACCOUNTING_EVENTS = {"start": 1, "stop": 2, "interim": 3}


class RadiusGeneratorError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


class RadiusGeneratorAction(str, Enum):
    ACCESS = "access"
    ACCOUNTING = "accounting"


class RadiusGeneratorDisposition(str, Enum):
    RESPONSE_ACCEPTED = "response_accepted"
    RESPONSE_SILENTLY_DISCARDED = "response_silently_discarded"
    TIMEOUT = "timeout"


@dataclass(frozen=True, slots=True)
class RadiusGeneratorAttribute:
    name: str
    value: str | int | bytes

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name or self.name != self.name.strip():
            raise ValueError("RADIUS generator dictionary attribute name is required")
        if not isinstance(self.value, str | int | bytes) or isinstance(self.value, bool):
            raise TypeError("RADIUS generator attribute value must be str, int, or bytes")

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
class RadiusAccessRequest:
    request_id: str
    username: str
    auth_method: str
    password: SecretValue | None
    password_reference: str | None
    service_type: int | None = None
    nas_identifier: str | None = None
    eap_message: bytes | None = None
    chap_challenge: bytes | None = None
    custom_attributes: tuple[RadiusGeneratorAttribute, ...] = ()
    duplicate_count: int = 0
    include_message_authenticator: bool = True

    @property
    def action(self) -> RadiusGeneratorAction:
        return RadiusGeneratorAction.ACCESS

    def __post_init__(self) -> None:
        _required_text(self.request_id, "RADIUS request ID")
        if self.auth_method not in {"pap", "chap", "eap"}:
            raise ValueError("RADIUS access auth method must be pap, chap, or eap")
        if self.auth_method in {"pap", "chap"}:
            _required_text(self.username, "RADIUS username")
            if not isinstance(self.password, SecretValue) or not self.password_reference:
                raise ValueError("RADIUS PAP/CHAP requires typed password and reference")
        elif not isinstance(self.eap_message, bytes) or not self.eap_message:
            raise ValueError("RADIUS EAP request requires opaque EAP bytes")
        if self.service_type is not None and not 0 <= self.service_type <= 0xFFFFFFFF:
            raise ValueError("RADIUS Service-Type is outside uint32")
        if self.nas_identifier is not None:
            _required_text(self.nas_identifier, "RADIUS NAS identifier")
        if self.chap_challenge is not None and not 1 <= len(self.chap_challenge) <= 253:
            raise ValueError("RADIUS CHAP challenge length is invalid")
        if self.duplicate_count < 0 or self.duplicate_count > 16:
            raise ValueError("RADIUS duplicate count must be between 0 and 16")


@dataclass(frozen=True, slots=True)
class RadiusAccountingRequest:
    request_id: str
    username: str
    event: str
    session_id: str
    custom_attributes: tuple[RadiusGeneratorAttribute, ...] = ()
    duplicate_count: int = 0

    @property
    def action(self) -> RadiusGeneratorAction:
        return RadiusGeneratorAction.ACCOUNTING

    def __post_init__(self) -> None:
        for value, label in (
            (self.request_id, "RADIUS request ID"),
            (self.username, "RADIUS accounting username"),
            (self.session_id, "RADIUS accounting session ID"),
        ):
            _required_text(value, label)
        if self.event not in _ACCOUNTING_EVENTS:
            raise ValueError("RADIUS accounting event must be start, interim, or stop")
        if self.duplicate_count < 0 or self.duplicate_count > 16:
            raise ValueError("RADIUS duplicate count must be between 0 and 16")


RadiusGeneratorRequest = RadiusAccessRequest | RadiusAccountingRequest


@dataclass(frozen=True, slots=True)
class RadiusGeneratorPlan:
    seed: int
    count: int
    requests_per_second: float
    requests: tuple[RadiusGeneratorRequest, ...]

    def __post_init__(self) -> None:
        if isinstance(self.seed, bool) or not isinstance(self.seed, int):
            raise TypeError("RADIUS generator seed must be an integer")
        if isinstance(self.count, bool) or not isinstance(self.count, int) or self.count <= 0:
            raise ValueError("RADIUS generator count must be positive")
        if (
            isinstance(self.requests_per_second, bool)
            or not isinstance(self.requests_per_second, int | float)
            or not math.isfinite(self.requests_per_second)
            or self.requests_per_second <= 0
        ):
            raise ValueError("RADIUS generator rate must be finite and positive")
        if not self.requests:
            raise ValueError("RADIUS generator requires request templates")
        if len({item.request_id for item in self.requests}) != len(self.requests):
            raise ValueError("RADIUS generator request IDs must be unique")

    @property
    def manifest(self) -> dict[str, object]:
        items: list[dict[str, object]] = []
        for request in self.requests:
            payload: dict[str, object] = {
                "action": request.action.value,
                "custom_attributes": [
                    {"name": item.name, "value_sha256": item.value_sha256}
                    for item in request.custom_attributes
                ],
                "duplicate_count": request.duplicate_count,
                "request_id": request.request_id,
                "username_sha256": hashlib.sha256(request.username.encode("utf-8")).hexdigest(),
            }
            if isinstance(request, RadiusAccessRequest):
                payload.update(
                    {
                        "auth_method": request.auth_method,
                        "eap_sha256": (
                            None
                            if request.eap_message is None
                            else hashlib.sha256(request.eap_message).hexdigest()
                        ),
                        "include_message_authenticator": request.include_message_authenticator,
                        "nas_identifier": request.nas_identifier,
                        "password_reference": request.password_reference,
                        "service_type": request.service_type,
                    }
                )
            else:
                payload.update(
                    {
                        "event": request.event,
                        "session_id_sha256": hashlib.sha256(
                            request.session_id.encode("utf-8")
                        ).hexdigest(),
                    }
                )
            items.append(payload)
        return {
            "count": self.count,
            "requests": items,
            "requests_per_second": self.requests_per_second,
            "seed": self.seed,
            "type": "netverify.radius.generator-plan.v1",
        }

    @property
    def plan_sha256(self) -> str:
        return _json_hash(self.manifest)


@dataclass(frozen=True, slots=True)
class RadiusGeneratorSafetyPolicy:
    policy_id: str
    destination_host: str
    destination_port: int
    destination_cidrs: tuple[str, ...]
    secret_policy_id: str
    dictionary_sha256: str
    safety_classes: tuple[str, ...]
    max_workflows: int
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
            _required_text(value, f"RADIUS generator {label}")
        destination = ipaddress.ip_address(self.destination_host)
        networks = tuple(
            ipaddress.ip_network(item, strict=False) for item in self.destination_cidrs
        )
        if (
            destination.is_unspecified
            or destination.is_multicast
            or not 1 <= self.destination_port <= 65535
        ):
            raise ValueError("RADIUS generator destination is invalid")
        if not networks or tuple(str(item) for item in networks) != self.destination_cidrs:
            raise ValueError("RADIUS generator destination CIDRs must be canonical")
        if any(item.version != destination.version for item in networks) or not any(
            destination in item for item in networks
        ):
            raise ValueError("RADIUS generator destination is outside signed CIDRs")
        _sha256(self.dictionary_sha256, "RADIUS dictionary hash")
        if tuple(sorted(self.safety_classes)) != _SAFETY_CLASSES:
            raise ValueError("RADIUS generator requires LEGACY_PROTOCOL and TEST_TRAFFIC")
        if any(
            getattr(self, name) <= 0
            for name in ("max_workflows", "max_packets", "max_response_bytes")
        ):
            raise ValueError("RADIUS generator bounded limits must be positive")
        if self.max_response_bytes > 4095 or self.max_retries < 0 or self.max_retries > 16:
            raise ValueError("RADIUS generator response/retry limit is invalid")
        for value in (self.max_requests_per_second, self.max_duration_seconds):
            if not isinstance(value, int | float) or not math.isfinite(value) or value <= 0:
                raise ValueError("RADIUS generator rate/duration limit is invalid")
        if self.issued_at_ns < 0 or self.expires_at_ns <= self.issued_at_ns:
            raise ValueError("RADIUS generator safety lease is invalid")
        if self.explicit_opt_in is not True or self.warning_acknowledged is not True:
            raise ValueError("RADIUS legacy test traffic requires explicit warning opt-in")
        if not isinstance(self.signature, bytes) or len(self.signature) != 64:
            raise ValueError("RADIUS generator safety signature must be Ed25519")

    def canonical_bytes(self) -> bytes:
        payload = asdict(self)
        payload.pop("signature")
        payload["destination_cidrs"] = list(self.destination_cidrs)
        payload["safety_classes"] = list(self.safety_classes)
        return _json_bytes(payload)


def sign_radius_generator_safety_policy(
    *, private_key: Ed25519PrivateKey, **values: object
) -> RadiusGeneratorSafetyPolicy:
    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError("RADIUS generator safety signer must be Ed25519")
    unsigned = RadiusGeneratorSafetyPolicy(
        **values,
        safety_classes=_SAFETY_CLASSES,
        explicit_opt_in=True,
        warning_acknowledged=True,
        signature=bytes(64),
    )
    return replace(unsigned, signature=private_key.sign(unsigned.canonical_bytes()))


@dataclass(frozen=True, slots=True)
class RadiusGeneratorLegacyPolicy:
    policy_id: str
    destination_cidrs: tuple[str, ...]
    request_ids: tuple[str, ...]
    reason: str
    issued_at_ns: int
    expires_at_ns: int
    signature: bytes

    def __post_init__(self) -> None:
        _required_text(self.policy_id, "RADIUS legacy generator policy ID")
        _required_text(self.reason, "RADIUS legacy generator reason")
        networks = tuple(
            ipaddress.ip_network(item, strict=False) for item in self.destination_cidrs
        )
        if not networks or tuple(str(item) for item in networks) != self.destination_cidrs:
            raise ValueError("RADIUS legacy generator CIDRs must be canonical")
        if not self.request_ids or len(self.request_ids) != len(set(self.request_ids)):
            raise ValueError("RADIUS legacy generator request IDs must be unique")
        if self.issued_at_ns < 0 or self.expires_at_ns <= self.issued_at_ns:
            raise ValueError("RADIUS legacy generator policy time window is invalid")
        if not isinstance(self.signature, bytes) or len(self.signature) != 64:
            raise ValueError("RADIUS legacy generator signature must be Ed25519")

    def canonical_bytes(self) -> bytes:
        return _json_bytes(
            {
                "destination_cidrs": list(self.destination_cidrs),
                "expires_at_ns": self.expires_at_ns,
                "issued_at_ns": self.issued_at_ns,
                "policy_id": self.policy_id,
                "reason": self.reason,
                "request_ids": list(self.request_ids),
            }
        )


def sign_radius_generator_legacy_policy(
    *, private_key: Ed25519PrivateKey, **values: object
) -> RadiusGeneratorLegacyPolicy:
    unsigned = RadiusGeneratorLegacyPolicy(**values, signature=bytes(64))
    return replace(unsigned, signature=private_key.sign(unsigned.canonical_bytes()))


@dataclass(frozen=True, slots=True)
class RadiusGeneratorConfig:
    destination_host: str
    destination_port: int
    local_host: str
    secret_policy_id: str
    secret_reference: str
    shared_secret: SecretValue
    dictionary: RadiusDictionaryMetadata
    response_timeout_seconds: float = 1.0
    max_challenge_rounds: int = 4
    inbox_packets: int = 64
    strict_response_profile: bool = False

    def __post_init__(self) -> None:
        destination = ipaddress.ip_address(self.destination_host)
        local = ipaddress.ip_address(self.local_host)
        if destination.version != local.version or local.is_unspecified:
            raise ValueError("RADIUS generator requires exact same-family local address")
        if not 1 <= self.destination_port <= 65535:
            raise ValueError("RADIUS generator destination port is invalid")
        _required_text(self.secret_policy_id, "RADIUS generator secret policy ID")
        _required_text(self.secret_reference, "RADIUS generator secret reference")
        if not isinstance(self.shared_secret, SecretValue):
            raise TypeError("RADIUS generator shared secret must be SecretValue")
        if not isinstance(self.dictionary, RadiusDictionaryMetadata):
            raise TypeError("RADIUS generator dictionary metadata is required")
        if (
            not math.isfinite(self.response_timeout_seconds)
            or not 0 < self.response_timeout_seconds <= 60
        ):
            raise ValueError("RADIUS generator response timeout is outside bounds")
        if not 1 <= self.max_challenge_rounds <= 16 or not 1 <= self.inbox_packets <= 4096:
            raise ValueError("RADIUS generator challenge/inbox bound is invalid")


@dataclass(frozen=True, slots=True)
class RadiusPreparedWorkflow:
    index: int
    request_id: str
    action: RadiusGeneratorAction
    identifier: int
    request_authenticator: bytes
    planned_offset_ns: int

    @property
    def deterministic_key(self) -> str:
        return _json_hash(
            {
                "action": self.action.value,
                "identifier": self.identifier,
                "index": self.index,
                "planned_offset_ns": self.planned_offset_ns,
                "request_authenticator": self.request_authenticator.hex(),
                "request_id": self.request_id,
            }
        )


@dataclass(frozen=True, slots=True)
class RadiusGeneratorPacketLedger:
    workflow_index: int
    request_id: str
    action: str
    round_index: int
    duplicate_ordinal: int
    attempt: int
    identifier: int
    request_code: str
    response_code: str | None
    disposition: RadiusGeneratorDisposition
    response_authenticator_status: RadiusAuthenticatorStatus
    message_authenticator_status: RadiusAuthenticatorStatus
    planned_offset_ns: int
    request_sha256: str
    response_sha256: str | None
    request_bytes: int
    response_bytes: int
    packet_identity_sha256: str
    logical_pending_key: str
    state_present: bool
    accounting_event: str | None
    actual_sent_ns: int
    actual_observed_ns: int
    absolute_attempt_deadline_ns: int
    plan_sha256: str
    dictionary_sha256: str

    @property
    def deterministic_request_key(self) -> str:
        payload = {
            "action": self.action,
            "attempt": self.attempt,
            "dictionary_sha256": self.dictionary_sha256,
            "duplicate_ordinal": self.duplicate_ordinal,
            "identifier": self.identifier,
            "plan_sha256": self.plan_sha256,
            "request_code": self.request_code,
            "request_id": self.request_id,
            "round_index": self.round_index,
            "state_present": self.state_present,
            "workflow_index": self.workflow_index,
        }
        if not self.state_present:
            payload["packet_identity_sha256"] = self.packet_identity_sha256
            payload["request_sha256"] = self.request_sha256
        else:
            payload["reactive_state_binding"] = "server-provided-state"
        return _json_hash(payload)

    @property
    def result_key(self) -> str:
        payload = asdict(self)
        payload["disposition"] = self.disposition.value
        payload["message_authenticator_status"] = self.message_authenticator_status.value
        payload["response_authenticator_status"] = self.response_authenticator_status.value
        return _json_hash(payload)


@dataclass(frozen=True, slots=True)
class RadiusGeneratorWorkflowResult:
    prepared: RadiusPreparedWorkflow
    status: str
    rounds: int
    response_code: str
    packet_ledgers: tuple[RadiusGeneratorPacketLedger, ...]

    @property
    def deterministic_key(self) -> str:
        return _json_hash(
            {
                "packet_request_keys": [
                    item.deterministic_request_key for item in self.packet_ledgers
                ],
                "prepared_key": self.prepared.deterministic_key,
                "response_code": self.response_code,
                "rounds": self.rounds,
                "status": self.status,
            }
        )


@dataclass(frozen=True, slots=True)
class RadiusGeneratorResult:
    plan_sha256: str
    policy_id: str
    lease_id: str
    destination: tuple[str, int]
    local_endpoint: tuple[str, int]
    strict_profile_status: str
    workflows: tuple[RadiusGeneratorWorkflowResult, ...]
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
                "strict_profile_status": self.strict_profile_status,
                "workflow_keys": [item.deterministic_key for item in self.workflows],
            }
        )


@dataclass(frozen=True, slots=True)
class RadiusResponseValidation:
    accepted: bool
    code: RadiusCode | None
    response_authenticator_status: RadiusAuthenticatorStatus
    message_authenticator_status: RadiusAuthenticatorStatus
    reason: str


class _RadiusGeneratorProtocol(asyncio.DatagramProtocol):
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


class RadiusGenerator:
    protocol_security = "RADIUS/UDP legacy MD5/HMAC-MD5; deterministic test nonces"

    def __init__(
        self,
        config: RadiusGeneratorConfig,
        safety_policy: RadiusGeneratorSafetyPolicy,
        policy_public_key: Ed25519PublicKey,
        *,
        legacy_policy: RadiusGeneratorLegacyPolicy | None = None,
        strict_draft_approval: RadiusStrictDraftApproval | None = None,
        strict_approval_public_key: Ed25519PublicKey | None = None,
        clock_ns: object = time.time_ns,
    ) -> None:
        if not callable(clock_ns):
            raise TypeError("RADIUS generator clock must be callable")
        self.config = config
        self.safety_policy = safety_policy
        self.policy_public_key = policy_public_key
        self.legacy_policy = legacy_policy
        self.strict_draft_approval = strict_draft_approval
        self.strict_approval_public_key = strict_approval_public_key
        self._clock_ns = clock_ns
        self._sent_packets = 0
        self._next_send_time = 0.0
        if config.strict_response_profile:
            if strict_draft_approval is None or strict_approval_public_key is None:
                raise RadiusGeneratorError(
                    "radius_generator_strict_unsupported",
                    "strict response profile requires O-02 exact draft -10 approval",
                )
            strict_draft_approval.validate(strict_approval_public_key)

    @property
    def strict_profile_status(self) -> str:
        return (
            "approved"
            if self.config.strict_response_profile
            else "unsupported_without_o02_approval"
        )

    def prepare(self, plan: RadiusGeneratorPlan) -> tuple[RadiusPreparedWorkflow, ...]:
        self._validate_plan_shape(plan)
        generator = random.Random(plan.seed)
        prepared: list[RadiusPreparedWorkflow] = []
        for index in range(plan.count):
            request = plan.requests[index % len(plan.requests)]
            prepared.append(
                RadiusPreparedWorkflow(
                    index=index,
                    request_id=request.request_id,
                    action=request.action,
                    identifier=generator.randrange(256),
                    request_authenticator=(
                        generator.randbytes(16)
                        if isinstance(request, RadiusAccessRequest)
                        else bytes(16)
                    ),
                    planned_offset_ns=round(index * 1_000_000_000 / plan.requests_per_second),
                )
            )
        return tuple(prepared)

    async def run(self, plan: RadiusGeneratorPlan) -> RadiusGeneratorResult:
        prepared = self.prepare(plan)
        self._validate_policy(plan)
        started_ns = int(self._clock_ns())
        loop = asyncio.get_running_loop()
        protocol = _RadiusGeneratorProtocol(self.config.inbox_packets, self._clock_ns)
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
        results: list[RadiusGeneratorWorkflowResult] = []
        self._sent_packets = 0
        self._next_send_time = run_start
        try:
            for item in prepared:
                delay = run_start + item.planned_offset_ns / 1_000_000_000 - loop.time()
                if delay > 0:
                    await asyncio.sleep(delay)
                if loop.time() >= run_deadline:
                    raise RadiusGeneratorError(
                        "radius_generator_deadline", "RADIUS generator deadline exceeded"
                    )
                request = plan.requests[item.index % len(plan.requests)]
                if isinstance(request, RadiusAccessRequest):
                    result = await self._run_access(
                        plan, item, request, transport, protocol, run_deadline
                    )
                else:
                    result = await self._run_accounting(
                        plan, item, request, transport, protocol, run_deadline
                    )
                results.append(result)
        finally:
            transport.close()
            await asyncio.sleep(0)
        return RadiusGeneratorResult(
            plan_sha256=plan.plan_sha256,
            policy_id=self.safety_policy.policy_id,
            lease_id=self.safety_policy.lease_id,
            destination=(self.config.destination_host, self.config.destination_port),
            local_endpoint=(str(ipaddress.ip_address(host)), int(port)),
            strict_profile_status=self.strict_profile_status,
            workflows=tuple(results),
            started_ns=started_ns,
            completed_ns=int(self._clock_ns()),
        )

    async def _run_access(
        self,
        plan: RadiusGeneratorPlan,
        prepared: RadiusPreparedWorkflow,
        request: RadiusAccessRequest,
        transport: asyncio.DatagramTransport,
        protocol: _RadiusGeneratorProtocol,
        run_deadline: float,
    ) -> RadiusGeneratorWorkflowResult:
        ledgers: list[RadiusGeneratorPacketLedger] = []
        state: bytes | None = None
        response_packet: RadiusPacket | None = None
        for round_index in range(self.config.max_challenge_rounds):
            identifier, authenticator = self._round_identity(prepared, plan.seed, round_index)
            packet = self._build_access_packet(
                request,
                identifier=identifier,
                request_authenticator=authenticator,
                state=state,
            )
            response, exchange_ledgers = await self._exchange(
                plan,
                prepared,
                packet,
                round_index=round_index,
                duplicate_ordinal=0,
                accounting_event=None,
                transport=transport,
                protocol=protocol,
                run_deadline=run_deadline,
            )
            ledgers.extend(exchange_ledgers)
            response_packet = decode_packet(response)
            for duplicate_ordinal in range(1, request.duplicate_count + 1):
                duplicate_response, duplicate_ledgers = await self._exchange(
                    plan,
                    prepared,
                    packet,
                    round_index=round_index,
                    duplicate_ordinal=duplicate_ordinal,
                    accounting_event=None,
                    transport=transport,
                    protocol=protocol,
                    run_deadline=run_deadline,
                )
                ledgers.extend(duplicate_ledgers)
                if duplicate_response != response:
                    raise RadiusGeneratorError(
                        "radius_generator_duplicate_response",
                        "duplicate request returned different response bytes",
                    )
            if response_packet.code is not RadiusCode.ACCESS_CHALLENGE:
                return RadiusGeneratorWorkflowResult(
                    prepared=prepared,
                    status=(
                        "accepted"
                        if response_packet.code is RadiusCode.ACCESS_ACCEPT
                        else "rejected"
                        if response_packet.code is RadiusCode.ACCESS_REJECT
                        else "protocol_error"
                    ),
                    rounds=round_index + 1,
                    response_code=response_packet.code.name.lower(),
                    packet_ledgers=tuple(ledgers),
                )
            states = response_packet.values(24)
            if len(states) != 1 or not states[0]:
                raise RadiusGeneratorError(
                    "radius_generator_challenge_state",
                    "Access-Challenge requires exactly one non-empty State",
                )
            state = states[0]
        raise RadiusGeneratorError(
            "radius_generator_challenge_limit", "Access-Challenge round limit exceeded"
        )

    async def _run_accounting(
        self,
        plan: RadiusGeneratorPlan,
        prepared: RadiusPreparedWorkflow,
        request: RadiusAccountingRequest,
        transport: asyncio.DatagramTransport,
        protocol: _RadiusGeneratorProtocol,
        run_deadline: float,
    ) -> RadiusGeneratorWorkflowResult:
        packet = self._build_accounting_packet(
            request,
            identifier=prepared.identifier,
        )
        response, ledgers = await self._exchange(
            plan,
            prepared,
            packet,
            round_index=0,
            duplicate_ordinal=0,
            accounting_event=request.event,
            transport=transport,
            protocol=protocol,
            run_deadline=run_deadline,
        )
        all_ledgers = list(ledgers)
        for duplicate_ordinal in range(1, request.duplicate_count + 1):
            duplicate_response, duplicate_ledgers = await self._exchange(
                plan,
                prepared,
                packet,
                round_index=0,
                duplicate_ordinal=duplicate_ordinal,
                accounting_event=request.event,
                transport=transport,
                protocol=protocol,
                run_deadline=run_deadline,
            )
            all_ledgers.extend(duplicate_ledgers)
            if duplicate_response != response:
                raise RadiusGeneratorError(
                    "radius_generator_duplicate_response",
                    "duplicate accounting request returned different response bytes",
                )
        parsed = decode_packet(response)
        return RadiusGeneratorWorkflowResult(
            prepared=prepared,
            status="acknowledged",
            rounds=1,
            response_code=parsed.code.name.lower(),
            packet_ledgers=tuple(all_ledgers),
        )

    async def _exchange(
        self,
        plan: RadiusGeneratorPlan,
        prepared: RadiusPreparedWorkflow,
        request: bytes,
        *,
        round_index: int,
        duplicate_ordinal: int,
        accounting_event: str | None,
        transport: asyncio.DatagramTransport,
        protocol: _RadiusGeneratorProtocol,
        run_deadline: float,
    ) -> tuple[bytes, tuple[RadiusGeneratorPacketLedger, ...]]:
        loop = asyncio.get_running_loop()
        request_packet = decode_packet(request)
        logical_key = _json_hash(
            {
                "action": prepared.action.value,
                "identifier": request_packet.identifier,
                "request_authenticator": request_packet.authenticator.hex(),
                "request_id": prepared.request_id,
                "round": round_index,
                "workflow": prepared.index,
            }
        )
        destination = (self.config.destination_host, self.config.destination_port)
        ledgers: list[RadiusGeneratorPacketLedger] = []
        for attempt in range(1, self.safety_policy.max_retries + 2):
            if loop.time() >= run_deadline:
                raise RadiusGeneratorError(
                    "radius_generator_deadline", "RADIUS generator deadline exceeded"
                )
            self._sent_packets += 1
            if self._sent_packets > self.safety_policy.max_packets:
                raise RadiusGeneratorError(
                    "radius_generator_packet_limit", "RADIUS generator packet limit exceeded"
                )
            send_at = max(loop.time(), self._next_send_time)
            if send_at >= run_deadline:
                raise RadiusGeneratorError(
                    "radius_generator_deadline", "RADIUS generator deadline exceeded"
                )
            if send_at > loop.time():
                await asyncio.sleep(send_at - loop.time())
            self._next_send_time = send_at + 1.0 / self.safety_policy.max_requests_per_second
            sent_ns = int(self._clock_ns())
            attempt_deadline = min(
                loop.time() + self.config.response_timeout_seconds,
                run_deadline,
            )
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
                            round_index,
                            duplicate_ordinal,
                            attempt,
                            accounting_event,
                            RadiusGeneratorDisposition.TIMEOUT,
                            RadiusAuthenticatorStatus.NOT_PRESENT,
                            RadiusAuthenticatorStatus.NOT_PRESENT,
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
                            round_index,
                            duplicate_ordinal,
                            attempt,
                            accounting_event,
                            RadiusGeneratorDisposition.TIMEOUT,
                            RadiusAuthenticatorStatus.NOT_PRESENT,
                            RadiusAuthenticatorStatus.NOT_PRESENT,
                            sent_ns,
                            int(self._clock_ns()),
                            absolute_deadline_ns,
                            logical_key,
                        )
                    )
                    break
                if endpoint != destination:
                    validation = RadiusResponseValidation(
                        False,
                        None,
                        RadiusAuthenticatorStatus.NOT_PRESENT,
                        RadiusAuthenticatorStatus.NOT_PRESENT,
                        "source_endpoint",
                    )
                elif len(response) > self.safety_policy.max_response_bytes:
                    validation = RadiusResponseValidation(
                        False,
                        None,
                        RadiusAuthenticatorStatus.INVALID,
                        RadiusAuthenticatorStatus.NOT_PRESENT,
                        "response_size",
                    )
                else:
                    validation = validate_radius_response(
                        response,
                        request_packet,
                        self.config.shared_secret,
                    )
                disposition = (
                    RadiusGeneratorDisposition.RESPONSE_ACCEPTED
                    if validation.accepted
                    else RadiusGeneratorDisposition.RESPONSE_SILENTLY_DISCARDED
                )
                ledgers.append(
                    self._ledger(
                        plan,
                        prepared,
                        request_packet,
                        request,
                        response,
                        round_index,
                        duplicate_ordinal,
                        attempt,
                        accounting_event,
                        disposition,
                        validation.response_authenticator_status,
                        validation.message_authenticator_status,
                        sent_ns,
                        observed_ns,
                        absolute_deadline_ns,
                        logical_key,
                    )
                )
                if validation.accepted:
                    return response, tuple(ledgers)
                # Invalid responses do not advance attempt or reset its absolute deadline.
            if attempt > self.safety_policy.max_retries:
                raise RadiusGeneratorError(
                    "radius_generator_timeout", "RADIUS response retry limit exceeded"
                )
        raise AssertionError("unreachable")

    def _build_access_packet(
        self,
        request: RadiusAccessRequest,
        *,
        identifier: int,
        request_authenticator: bytes,
        state: bytes | None,
    ) -> bytes:
        attributes: list[bytes] = []
        if request.username:
            attributes.append(encode_attribute(1, request.username.encode("utf-8")))
        if request.auth_method == "pap":
            password = _secret_bytes(request.password)
            try:
                attributes.append(
                    encode_attribute(
                        2,
                        encode_user_password(
                            password, request_authenticator, self.config.shared_secret
                        ),
                    )
                )
            finally:
                _wipe(password)
        elif request.auth_method == "chap":
            password = _secret_bytes(request.password)
            challenge = request.chap_challenge or request_authenticator
            try:
                chap_id = identifier
                response = hashlib.md5(
                    bytes((chap_id,)) + password + challenge,
                    usedforsecurity=False,
                ).digest()
            finally:
                _wipe(password)
            attributes.append(encode_attribute(3, bytes((chap_id,)) + response))
            if request.chap_challenge is not None:
                attributes.append(encode_attribute(60, request.chap_challenge))
        else:
            assert request.eap_message is not None
            for offset in range(0, len(request.eap_message), 253):
                attributes.append(encode_attribute(79, request.eap_message[offset : offset + 253]))
        if state is not None:
            attributes.append(encode_attribute(24, state))
        if request.nas_identifier is not None:
            attributes.append(encode_attribute(32, request.nas_identifier.encode("utf-8")))
        if request.service_type is not None:
            attributes.append(encode_attribute(6, struct.pack("!I", request.service_type)))
        attributes.extend(
            self._encode_custom(request.custom_attributes, reserved=_RESERVED_ACCESS_TYPES)
        )
        if request.include_message_authenticator:
            attributes.append(encode_attribute(MESSAGE_AUTHENTICATOR, bytes(16)))
        elif not self._legacy_allowed(request.request_id):
            raise RadiusGeneratorError(
                "radius_generator_legacy_policy",
                "missing Message-Authenticator fixture lacks signed negative-test policy",
            )
        packet = encode_request(
            RadiusCode.ACCESS_REQUEST,
            identifier,
            request_authenticator,
            tuple(attributes),
        )
        if request.include_message_authenticator:
            digest = calculate_message_authenticator(packet, self.config.shared_secret)
            packet = _insert_message_authenticator(packet, digest)
            if (
                verify_message_authenticator(packet, self.config.shared_secret)
                is not RadiusAuthenticatorStatus.VALID
            ):
                raise AssertionError("generated Access-Request Message-Authenticator is invalid")
        return packet

    def _build_accounting_packet(
        self,
        request: RadiusAccountingRequest,
        *,
        identifier: int,
    ) -> bytes:
        attributes = [
            encode_attribute(MESSAGE_AUTHENTICATOR, bytes(16)),
            encode_attribute(1, request.username.encode("utf-8")),
            encode_attribute(40, struct.pack("!I", _ACCOUNTING_EVENTS[request.event])),
            encode_attribute(44, request.session_id.encode("utf-8")),
        ]
        attributes.extend(
            self._encode_custom(request.custom_attributes, reserved=_RESERVED_ACCOUNTING_TYPES)
        )
        packet = encode_request(
            RadiusCode.ACCOUNTING_REQUEST,
            identifier,
            bytes(16),
            tuple(attributes),
        )
        digest = calculate_message_authenticator(
            packet,
            self.config.shared_secret,
            zero_packet_authenticator=True,
        )
        packet = _insert_message_authenticator(packet, digest)
        authenticator = calculate_accounting_request_authenticator(
            packet, self.config.shared_secret
        )
        return packet[:4] + authenticator + packet[20:]

    def _encode_custom(
        self,
        attributes: tuple[RadiusGeneratorAttribute, ...],
        *,
        reserved: frozenset[int],
    ) -> tuple[bytes, ...]:
        entries = {item.name: item for item in self.config.dictionary.entries}
        encoded: list[bytes] = []
        for attribute in attributes:
            entry = entries.get(attribute.name)
            if entry is None:
                raise RadiusGeneratorError(
                    "radius_generator_dictionary",
                    f"dictionary attribute is unknown: {attribute.name}",
                )
            if entry.attribute_type in reserved:
                raise RadiusGeneratorError(
                    "radius_generator_reserved_attribute",
                    f"reserved attribute must use typed request field: {attribute.name}",
                )
            value = _encode_dictionary_value(entry, attribute.value)
            if entry.attribute_type == 26:
                assert entry.vendor_id is not None and entry.vendor_type is not None
                encoded.append(encode_vendor_attribute(entry.vendor_id, entry.vendor_type, value))
            else:
                encoded.append(encode_attribute(entry.attribute_type, value))
        return tuple(encoded)

    def _legacy_allowed(self, request_id: str) -> bool:
        policy = self.legacy_policy
        if policy is None:
            return False
        now_ns = int(self._clock_ns())
        if not policy.issued_at_ns <= now_ns < policy.expires_at_ns:
            return False
        try:
            self.policy_public_key.verify(policy.signature, policy.canonical_bytes())
        except InvalidSignature:
            return False
        destination = ipaddress.ip_address(self.config.destination_host)
        return request_id in policy.request_ids and any(
            destination in ipaddress.ip_network(item) for item in policy.destination_cidrs
        )

    def _validate_plan_shape(self, plan: RadiusGeneratorPlan) -> None:
        if plan.count > self.safety_policy.max_workflows:
            raise RadiusGeneratorError(
                "radius_generator_count", "workflow count exceeds signed policy"
            )
        if plan.requests_per_second > self.safety_policy.max_requests_per_second:
            raise RadiusGeneratorError(
                "radius_generator_rate", "request rate exceeds signed policy"
            )
        planned_duration = (plan.count - 1) / plan.requests_per_second
        if planned_duration > self.safety_policy.max_duration_seconds:
            raise RadiusGeneratorError(
                "radius_generator_duration", "planned duration exceeds signed policy"
            )
        estimated_packets = 0
        for index in range(plan.count):
            request = plan.requests[index % len(plan.requests)]
            rounds = (
                self.config.max_challenge_rounds if isinstance(request, RadiusAccessRequest) else 1
            )
            estimated_packets += (
                rounds * (1 + request.duplicate_count) * (1 + self.safety_policy.max_retries)
            )
        if estimated_packets > self.safety_policy.max_packets:
            raise RadiusGeneratorError(
                "radius_generator_packet_limit",
                "worst-case request/retry/challenge count exceeds signed packet limit",
            )

    def _validate_policy(self, plan: RadiusGeneratorPlan) -> None:
        policy = self.safety_policy
        now_ns = int(self._clock_ns())
        if not policy.issued_at_ns <= now_ns < policy.expires_at_ns:
            raise RadiusGeneratorError(
                "radius_generator_policy_expired", "RADIUS generator safety lease is expired"
            )
        if (policy.destination_host, policy.destination_port) != (
            self.config.destination_host,
            self.config.destination_port,
        ):
            raise RadiusGeneratorError(
                "radius_generator_destination", "destination differs from signed policy"
            )
        if policy.secret_policy_id != self.config.secret_policy_id:
            raise RadiusGeneratorError(
                "radius_generator_secret_policy", "secret policy differs from signed policy"
            )
        if policy.dictionary_sha256 != self.config.dictionary.profile_sha256:
            raise RadiusGeneratorError(
                "radius_generator_dictionary", "dictionary differs from signed policy"
            )
        try:
            self.policy_public_key.verify(policy.signature, policy.canonical_bytes())
        except InvalidSignature as cause:
            raise RadiusGeneratorError(
                "radius_generator_policy_signature", "safety policy signature is invalid"
            ) from cause
        self._validate_plan_shape(plan)

    @staticmethod
    def _round_identity(
        prepared: RadiusPreparedWorkflow, seed: int, round_index: int
    ) -> tuple[int, bytes]:
        if round_index == 0:
            return prepared.identifier, prepared.request_authenticator
        raw = hmac.new(
            str(seed).encode("ascii"),
            f"{prepared.index}|{prepared.request_id}|{round_index}".encode(),
            hashlib.sha256,
        ).digest()
        return raw[0], raw[1:17]

    def _ledger(
        self,
        plan: RadiusGeneratorPlan,
        prepared: RadiusPreparedWorkflow,
        request_packet: RadiusPacket,
        request: bytes,
        response: bytes | None,
        round_index: int,
        duplicate_ordinal: int,
        attempt: int,
        accounting_event: str | None,
        disposition: RadiusGeneratorDisposition,
        ra_status: RadiusAuthenticatorStatus,
        ma_status: RadiusAuthenticatorStatus,
        sent_ns: int,
        observed_ns: int,
        absolute_deadline_ns: int,
        logical_key: str,
    ) -> RadiusGeneratorPacketLedger:
        response_packet: RadiusPacket | None = None
        if response is not None:
            try:
                response_packet = decode_packet(response)
            except RadiusCodecError:
                pass
        request_hash = hashlib.sha256(request).hexdigest()
        return RadiusGeneratorPacketLedger(
            workflow_index=prepared.index,
            request_id=prepared.request_id,
            action=prepared.action.value,
            round_index=round_index,
            duplicate_ordinal=duplicate_ordinal,
            attempt=attempt,
            identifier=request_packet.identifier,
            request_code=request_packet.code.name.lower(),
            response_code=None if response_packet is None else response_packet.code.name.lower(),
            disposition=disposition,
            response_authenticator_status=ra_status,
            message_authenticator_status=ma_status,
            planned_offset_ns=prepared.planned_offset_ns,
            request_sha256=request_hash,
            response_sha256=None if response is None else hashlib.sha256(response).hexdigest(),
            request_bytes=len(request),
            response_bytes=0 if response is None else len(response),
            packet_identity_sha256=request_hash,
            logical_pending_key=logical_key,
            state_present=bool(request_packet.values(24)),
            accounting_event=accounting_event,
            actual_sent_ns=sent_ns,
            actual_observed_ns=observed_ns,
            absolute_attempt_deadline_ns=absolute_deadline_ns,
            plan_sha256=plan.plan_sha256,
            dictionary_sha256=self.config.dictionary.profile_sha256,
        )


def validate_radius_response(
    response: bytes,
    request: RadiusPacket,
    shared_secret: SecretValue,
) -> RadiusResponseValidation:
    """Validate response correlation, Response Authenticator, then MA in that order."""

    try:
        packet = decode_packet(response)
    except RadiusCodecError:
        return RadiusResponseValidation(
            False,
            None,
            RadiusAuthenticatorStatus.INVALID,
            RadiusAuthenticatorStatus.NOT_PRESENT,
            "malformed_response",
        )
    expected_codes = (
        {
            RadiusCode.ACCESS_ACCEPT,
            RadiusCode.ACCESS_REJECT,
            RadiusCode.ACCESS_CHALLENGE,
            RadiusCode.PROTOCOL_ERROR,
        }
        if request.code is RadiusCode.ACCESS_REQUEST
        else {RadiusCode.ACCOUNTING_RESPONSE}
    )
    if packet.identifier != request.identifier or packet.code not in expected_codes:
        return RadiusResponseValidation(
            False,
            packet.code,
            RadiusAuthenticatorStatus.INVALID,
            RadiusAuthenticatorStatus.NOT_PRESENT,
            "response_correlation",
        )
    expected_ra = calculate_response_authenticator(
        packet.raw,
        request.authenticator,
        shared_secret,
    )
    if not hmac.compare_digest(expected_ra, packet.authenticator):
        return RadiusResponseValidation(
            False,
            packet.code,
            RadiusAuthenticatorStatus.INVALID,
            RadiusAuthenticatorStatus.NOT_PRESENT,
            "response_authenticator",
        )
    ma_status = verify_message_authenticator(
        packet.raw,
        shared_secret,
        request_authenticator=request.authenticator,
        required=True,
    )
    if ma_status is not RadiusAuthenticatorStatus.VALID:
        return RadiusResponseValidation(
            False,
            packet.code,
            RadiusAuthenticatorStatus.VALID,
            ma_status,
            "message_authenticator",
        )
    return RadiusResponseValidation(
        True,
        packet.code,
        RadiusAuthenticatorStatus.VALID,
        RadiusAuthenticatorStatus.VALID,
        "valid",
    )


def _insert_message_authenticator(packet: bytes, digest: bytes) -> bytes:
    parsed = decode_packet(packet)
    mutable = bytearray(parsed.raw)
    cursor = 20
    found = False
    for attribute in parsed.attributes:
        if attribute.type == MESSAGE_AUTHENTICATOR:
            if found or len(attribute.value) != 16:
                raise RadiusGeneratorError(
                    "radius_generator_message_authenticator",
                    "generated packet requires one Message-Authenticator",
                )
            mutable[cursor + 2 : cursor + 18] = digest
            found = True
        cursor += len(attribute.raw)
    if not found:
        raise RadiusGeneratorError(
            "radius_generator_message_authenticator",
            "generated packet is missing Message-Authenticator",
        )
    return bytes(mutable)


def _encode_dictionary_value(
    entry: RadiusDictionaryEntry,
    value: str | int | bytes,
) -> bytes:
    if entry.value_kind == "text":
        if not isinstance(value, str):
            raise RadiusGeneratorError(
                "radius_generator_dictionary_type", f"{entry.name} requires text"
            )
        return value.encode("utf-8")
    if entry.value_kind == "integer":
        if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 0xFFFFFFFF:
            raise RadiusGeneratorError(
                "radius_generator_dictionary_type", f"{entry.name} requires uint32"
            )
        return struct.pack("!I", value)
    if entry.value_kind == "ipv4":
        if not isinstance(value, str):
            raise RadiusGeneratorError(
                "radius_generator_dictionary_type", f"{entry.name} requires IPv4 text"
            )
        address = ipaddress.ip_address(value)
        if address.version != 4:
            raise RadiusGeneratorError(
                "radius_generator_dictionary_type", f"{entry.name} requires IPv4"
            )
        return address.packed
    if entry.value_kind in {"bytes", "vsa"}:
        if not isinstance(value, bytes):
            raise RadiusGeneratorError(
                "radius_generator_dictionary_type", f"{entry.name} requires bytes"
            )
        return value
    raise RadiusGeneratorError(
        "radius_generator_dictionary_type", f"unsupported dictionary kind: {entry.value_kind}"
    )


def _secret_bytes(value: SecretValue | None) -> bytes:
    if not isinstance(value, SecretValue):
        raise TypeError("RADIUS generator password must be SecretValue")
    return value.reveal_bytes()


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


def _wipe(value: bytes) -> None:
    mutable = bytearray(value)
    for index in range(len(mutable)):
        mutable[index] = 0
