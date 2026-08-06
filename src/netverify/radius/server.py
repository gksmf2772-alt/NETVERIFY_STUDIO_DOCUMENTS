"""Policy-gated RADIUS/UDP Access, Challenge, and Accounting server."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import math
import secrets
import socket
import time
from collections import OrderedDict, deque
from dataclasses import asdict, dataclass
from enum import Enum

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .codec import (
    RadiusAuthenticatorStatus,
    RadiusCode,
    RadiusCodecError,
    RadiusPacket,
    decode_integer,
    decode_ipv4,
    decode_packet,
    decrypt_user_password,
    encode_attribute,
    encode_response,
    verify_accounting_request_authenticator,
    verify_message_authenticator,
)
from .policy import (
    RadiusAccessRule,
    RadiusClientBinding,
    RadiusLegacyMissingMaPolicy,
    RadiusPolicySet,
    RadiusSafetyPolicy,
    RadiusStrictDraftApproval,
    validate_radius_safety_policy,
)


class RadiusServerError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


class RadiusDisposition(str, Enum):
    SENT = "sent"
    DUPLICATE_SENT = "duplicate_sent"
    SILENT_DISCARD = "silent_discard"
    DENIED_CLIENT = "denied_client"
    DENIED_RATE = "denied_rate"
    DENIED_LEASE = "denied_lease"
    DENIED_LIMIT = "denied_limit"
    PROFILE_DROP = "profile_drop"


@dataclass(frozen=True, slots=True)
class RadiusFaultProfile:
    primary_delay_seconds: float = 0.0
    secondary_delay_seconds: float = 0.0
    drop_primary_every_n: int = 0

    def __post_init__(self) -> None:
        for value in (self.primary_delay_seconds, self.secondary_delay_seconds):
            if (
                not isinstance(value, int | float)
                or not math.isfinite(value)
                or not 0 <= value <= 60
            ):
                raise ValueError(
                    "RADIUS injected delay must be finite and between 0 and 60 seconds"
                )
        if isinstance(self.drop_primary_every_n, bool) or self.drop_primary_every_n < 0:
            raise ValueError("RADIUS primary drop interval must be non-negative")

    @property
    def profile_sha256(self) -> str:
        payload = {
            "drop_primary_every_n": self.drop_primary_every_n,
            "primary_delay_seconds": self.primary_delay_seconds,
            "secondary_delay_seconds": self.secondary_delay_seconds,
            "type": "netverify.radius.fault-profile.v1",
        }
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()


@dataclass(frozen=True, slots=True)
class RadiusServerConfig:
    host: str
    port: int
    secret_policy_id: str
    state_ttl_seconds: float = 30.0
    duplicate_ttl_seconds: float = 30.0
    strict_profile: bool = False

    def __post_init__(self) -> None:
        address = ipaddress.ip_address(self.host)
        if address.is_unspecified or address.is_multicast:
            raise ValueError("RADIUS server requires one exact listener address")
        if not 0 <= self.port <= 65535:
            raise ValueError("RADIUS server port must be 0..65535")
        if not self.secret_policy_id:
            raise ValueError("RADIUS secret policy ID is required")
        for value in (self.state_ttl_seconds, self.duplicate_ttl_seconds):
            if not math.isfinite(value) or value <= 0 or value > 3600:
                raise ValueError("RADIUS state/cache TTL must be finite and bounded")


@dataclass(frozen=True, slots=True)
class RadiusLedgerEntry:
    sequence: int
    client_id: str | None
    client_endpoint: tuple[str, int]
    client_role: str | None
    failover_group: str | None
    code: str | None
    identifier: int | None
    request_authenticator_status: RadiusAuthenticatorStatus
    message_authenticator_status: RadiusAuthenticatorStatus
    disposition: RadiusDisposition
    reason: str
    request_sha256: str
    response_sha256: str | None
    packet_identity_sha256: str
    logical_request_key: str | None
    duplicate: bool
    policy_invoked: bool
    accounting_invoked: bool
    matched_rule_id: str | None
    decision: str | None
    decision_trace: tuple[str, ...]
    username_sha256: str | None
    state_status: str | None
    accounting_event: str | None
    accounting_session_sha256: str | None
    attribute_summary: tuple[str, ...]
    injected_delay_ns: int
    received_ns: int
    completed_ns: int
    policy_sha256: str
    dictionary_sha256: str
    fault_profile_sha256: str

    @property
    def result_key(self) -> str:
        payload = asdict(self)
        payload["disposition"] = self.disposition.value
        payload["request_authenticator_status"] = self.request_authenticator_status.value
        payload["message_authenticator_status"] = self.message_authenticator_status.value
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode()
        ).hexdigest()


@dataclass(frozen=True, slots=True)
class RadiusServerStats:
    received: int
    sent: int
    duplicates: int
    silent_discards: int
    policy_decisions: int
    accounting_records: int
    challenges: int


@dataclass(slots=True)
class _DuplicateEntry:
    response: bytes
    expires_ns: int
    logical_key: str


@dataclass(slots=True)
class _ChallengeState:
    client_id: str
    username: str
    rule_id: str
    expires_ns: int


class _RadiusProtocol(asyncio.DatagramProtocol):
    def __init__(self, server: RadiusServer) -> None:
        self.server = server

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        self.server._receive(bytes(data), (str(addr[0]), int(addr[1])))


class RadiusServer:
    protocol_security = "RADIUS/UDP legacy MD5/HMAC-MD5; not-modern-encryption"

    def __init__(
        self,
        config: RadiusServerConfig,
        policy_set: RadiusPolicySet,
        safety_policy: RadiusSafetyPolicy,
        safety_public_key: Ed25519PublicKey,
        *,
        fault_profile: RadiusFaultProfile | None = None,
        legacy_missing_ma_policy: RadiusLegacyMissingMaPolicy | None = None,
        strict_draft_approval: RadiusStrictDraftApproval | None = None,
        strict_approval_public_key: Ed25519PublicKey | None = None,
        clock_ns: object = time.time_ns,
    ) -> None:
        self.config = config
        self.policy_set = policy_set
        self.safety_policy = safety_policy
        self.safety_public_key = safety_public_key
        self.fault_profile = fault_profile or RadiusFaultProfile()
        self.legacy_missing_ma_policy = legacy_missing_ma_policy
        self.strict_draft_approval = strict_draft_approval
        self.strict_approval_public_key = strict_approval_public_key
        self._clock_ns = clock_ns
        self.ledger: list[RadiusLedgerEntry] = []
        self._transport: asyncio.DatagramTransport | None = None
        self._endpoint: tuple[str, int] | None = None
        self._tasks: set[asyncio.Task[None]] = set()
        self._duplicates: OrderedDict[str, _DuplicateEntry] = OrderedDict()
        self._states: OrderedDict[bytes, _ChallengeState] = OrderedDict()
        self._accounting_states: OrderedDict[str, str] = OrderedDict()
        self._rate_windows: dict[str, deque[int]] = {}
        self._received = 0
        self._sent = 0
        self._duplicate_count = 0
        self._silent_discards = 0
        self._policy_decisions = 0
        self._accounting_records = 0
        self._challenges = 0
        self._closed = False
        if config.strict_profile:
            if strict_draft_approval is None or strict_approval_public_key is None:
                raise RadiusServerError(
                    "radius_strict_unsupported",
                    "strict draft -10 profile requires an O-02 exact snapshot approval",
                )
            strict_draft_approval.validate(strict_approval_public_key)

    @property
    def strict_profile_status(self) -> str:
        return "approved" if self.config.strict_profile else "unsupported_without_o02_approval"

    @property
    def endpoint(self) -> tuple[str, int]:
        if self._endpoint is None:
            raise RadiusServerError("radius_server_state", "RADIUS server is not running")
        return self._endpoint

    @property
    def stats(self) -> RadiusServerStats:
        return RadiusServerStats(
            self._received,
            self._sent,
            self._duplicate_count,
            self._silent_discards,
            self._policy_decisions,
            self._accounting_records,
            self._challenges,
        )

    async def start(self) -> tuple[str, int]:
        if self._transport is not None:
            return self.endpoint
        if self._closed:
            raise RadiusServerError("radius_server_state", "closed server cannot restart")
        validate_radius_safety_policy(
            self.safety_policy,
            self.safety_public_key,
            now_ns=int(self._clock_ns()),
            listener_host=self.config.host,
            listener_port=self.config.port,
            secret_policy_id=self.config.secret_policy_id,
            policy_set=self.policy_set,
            fault_profile_sha256=self.fault_profile.profile_sha256,
        )
        loop = asyncio.get_running_loop()
        family = (
            socket.AF_INET
            if ipaddress.ip_address(self.config.host).version == 4
            else socket.AF_INET6
        )
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _RadiusProtocol(self),
            local_addr=(self.config.host, self.config.port),
            family=family,
        )
        self._transport = transport
        host, port = transport.get_extra_info("sockname")[:2]
        self._endpoint = (str(ipaddress.ip_address(host)), int(port))
        return self.endpoint

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._transport is not None:
            self._transport.close()
        for task in tuple(self._tasks):
            task.cancel()
        if self._tasks:
            await asyncio.gather(*tuple(self._tasks), return_exceptions=True)
        await asyncio.sleep(0)

    async def __aenter__(self) -> RadiusServer:
        await self.start()
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()

    def _receive(self, raw: bytes, client_endpoint: tuple[str, int]) -> None:
        if self._closed or self._transport is None:
            return
        self._received += 1
        sequence = self._received
        received_ns = int(self._clock_ns())
        packet_hash = hashlib.sha256(raw).hexdigest()
        client = self.policy_set.client_for(client_endpoint[0])
        if sequence > self.safety_policy.max_packets:
            self._record_basic(
                sequence,
                client,
                client_endpoint,
                None,
                RadiusDisposition.DENIED_LIMIT,
                "packet_limit",
                raw,
                received_ns,
            )
            return
        if client is None:
            self._record_basic(
                sequence,
                None,
                client_endpoint,
                None,
                RadiusDisposition.DENIED_CLIENT,
                "client_source",
                raw,
                received_ns,
            )
            return
        if not self.safety_policy.issued_at_ns <= received_ns < self.safety_policy.expires_at_ns:
            self._record_basic(
                sequence,
                client,
                client_endpoint,
                None,
                RadiusDisposition.DENIED_LEASE,
                "lease_expired",
                raw,
                received_ns,
            )
            return
        if not self._rate_allowed(client.client_id, received_ns):
            self._record_basic(
                sequence,
                client,
                client_endpoint,
                None,
                RadiusDisposition.DENIED_RATE,
                "client_rate",
                raw,
                received_ns,
            )
            return
        try:
            packet = decode_packet(raw, max_packet_bytes=self.safety_policy.max_packet_bytes)
        except RadiusCodecError as error:
            self._silent_discards += 1
            self._record_basic(
                sequence,
                client,
                client_endpoint,
                None,
                RadiusDisposition.SILENT_DISCARD,
                error.code,
                raw,
                received_ns,
            )
            return
        if packet.code not in {RadiusCode.ACCESS_REQUEST, RadiusCode.ACCOUNTING_REQUEST}:
            self._silent_discards += 1
            self._record_basic(
                sequence,
                client,
                client_endpoint,
                packet,
                RadiusDisposition.SILENT_DISCARD,
                "unsupported_request_code",
                raw,
                received_ns,
            )
            return
        ra_status, ma_status = self._verify_request(packet, client, client_endpoint[0], received_ns)
        if ra_status is RadiusAuthenticatorStatus.INVALID or ma_status in {
            RadiusAuthenticatorStatus.INVALID,
            RadiusAuthenticatorStatus.NOT_PRESENT,
        }:
            self._silent_discards += 1
            self._record_packet(
                sequence,
                client,
                client_endpoint,
                packet,
                ra_status,
                ma_status,
                RadiusDisposition.SILENT_DISCARD,
                "request_authentication",
                raw,
                None,
                received_ns,
            )
            return
        duplicate_key = self._duplicate_key(client, packet, packet_hash)
        self._purge(received_ns)
        cached = self._duplicates.get(duplicate_key)
        if cached is not None:
            self._duplicate_count += 1
            self._duplicates.move_to_end(duplicate_key)
            self._send_or_schedule(cached.response, client_endpoint, client, sequence)
            self._record_packet(
                sequence,
                client,
                client_endpoint,
                packet,
                ra_status,
                ma_status,
                RadiusDisposition.DUPLICATE_SENT,
                "duplicate_cache",
                raw,
                cached.response,
                received_ns,
                duplicate=True,
                logical_key=cached.logical_key,
            )
            return
        try:
            response, details = self._process(packet, client, received_ns)
        except RadiusCodecError as error:
            self._silent_discards += 1
            self._record_packet(
                sequence,
                client,
                client_endpoint,
                packet,
                ra_status,
                ma_status,
                RadiusDisposition.SILENT_DISCARD,
                error.code,
                raw,
                None,
                received_ns,
            )
            return
        logical_key = hashlib.sha256(
            f"{client.client_id}|{packet.code.value}|{packet.identifier}|{packet.authenticator.hex()}".encode()
        ).hexdigest()
        self._duplicates[duplicate_key] = _DuplicateEntry(
            response,
            received_ns + round(self.config.duplicate_ttl_seconds * 1_000_000_000),
            logical_key,
        )
        while len(self._duplicates) > self.safety_policy.max_cache_entries:
            self._duplicates.popitem(last=False)
        dropped = (
            client.role == "primary"
            and self.fault_profile.drop_primary_every_n
            and sequence % self.fault_profile.drop_primary_every_n == 0
        )
        disposition = RadiusDisposition.PROFILE_DROP if dropped else RadiusDisposition.SENT
        if not dropped:
            self._send_or_schedule(response, client_endpoint, client, sequence)
        self._record_packet(
            sequence,
            client,
            client_endpoint,
            packet,
            ra_status,
            ma_status,
            disposition,
            "processed",
            raw,
            response if not dropped else None,
            received_ns,
            logical_key=logical_key,
            **details,
        )

    def _verify_request(
        self, packet: RadiusPacket, client: RadiusClientBinding, address: str, now_ns: int
    ) -> tuple[RadiusAuthenticatorStatus, RadiusAuthenticatorStatus]:
        if packet.code is RadiusCode.ACCESS_REQUEST:
            ra_status = RadiusAuthenticatorStatus.UNVERIFIABLE_BY_DESIGN
            ma_status = verify_message_authenticator(
                packet.raw, client.shared_secret, required=True
            )
            if (
                ma_status is RadiusAuthenticatorStatus.NOT_PRESENT
                and self.legacy_missing_ma_policy is not None
                and self.legacy_missing_ma_policy.allows(address, now_ns, self.safety_public_key)
            ):
                ma_status = RadiusAuthenticatorStatus.NOT_REQUIRED
            return ra_status, ma_status
        ra_status = verify_accounting_request_authenticator(packet.raw, client.shared_secret)
        ma_status = verify_message_authenticator(
            packet.raw,
            client.shared_secret,
            zero_packet_authenticator=True,
            required=True,
        )
        return ra_status, ma_status

    def _process(
        self, packet: RadiusPacket, client: RadiusClientBinding, now_ns: int
    ) -> tuple[bytes, dict[str, object]]:
        if packet.code is RadiusCode.ACCOUNTING_REQUEST:
            return self._process_accounting(packet, client)
        return self._process_access(packet, client, now_ns)

    def _process_access(
        self, packet: RadiusPacket, client: RadiusClientBinding, now_ns: int
    ) -> tuple[bytes, dict[str, object]]:
        username = _text_value(packet, 1)
        user = self.policy_set.user_for(username)
        authentication = "none"
        authenticated = False
        passwords = packet.values(2)
        chap_values = packet.values(3)
        eap = b"".join(packet.values(79))
        if len(passwords) == 1:
            candidate = bytearray(
                decrypt_user_password(passwords[0], packet.authenticator, client.shared_secret)
            )
            authentication = "pap"
            try:
                authenticated = user is not None and user.verify_password(bytes(candidate))
            finally:
                for index in range(len(candidate)):
                    candidate[index] = 0
        elif len(chap_values) == 1 and len(chap_values[0]) == 17:
            authentication = "chap"
            challenge_values = packet.values(60)
            challenge = challenge_values[0] if len(challenge_values) == 1 else packet.authenticator
            authenticated = user is not None and user.verify_chap(
                chap_values[0][0], chap_values[0][1:], challenge
            )
        elif eap:
            authentication = "eap_opaque"
            authenticated = True
        state_values = packet.values(24)
        state_status: str | None = None
        resumed_rule: str | None = None
        if state_values:
            if len(state_values) != 1:
                authenticated = False
                state_status = "invalid"
            else:
                state = self._states.get(state_values[0])
                if (
                    state is None
                    or state.expires_ns <= now_ns
                    or state.client_id != client.client_id
                    or state.username != username
                ):
                    authenticated = False
                    state_status = "invalid"
                else:
                    resumed_rule = state.rule_id
                    state_status = "valid"
                    del self._states[state_values[0]]
        nas_identifier = _text_value(packet, 32)
        nas_ip = _ipv4_value(packet, 4)
        service_type = _integer_value(packet, 6)
        groups = () if user is None else user.groups
        evaluations: list[str] = []
        matched: RadiusAccessRule | None = None
        for rule in self.policy_set.access_rules:
            matches, trace = rule.matches(
                client_id=client.client_id,
                username=username,
                groups=groups,
                nas_identifier=nas_identifier,
                nas_ip=nas_ip,
                service_type=service_type,
                attributes=packet.attributes,
            )
            evaluations.append(f"{rule.rule_id}:{';'.join(trace)}")
            if matches:
                matched = rule
                break
        self._policy_decisions += 1
        outcome = "reject" if matched is None or not authenticated else matched.outcome
        response_attributes = () if matched is None else matched.response_attributes
        if (
            resumed_rule is not None
            and matched is not None
            and resumed_rule == matched.rule_id
            and authenticated
        ):
            outcome = "accept"
        if outcome == "challenge" and matched is not None:
            token = secrets.token_bytes(32)
            self._states[token] = _ChallengeState(
                client.client_id,
                username,
                matched.rule_id,
                now_ns + round(self.config.state_ttl_seconds * 1_000_000_000),
            )
            while len(self._states) > self.safety_policy.max_state_entries:
                self._states.popitem(last=False)
            response_attributes = (
                encode_attribute(24, token),
                encode_attribute(18, matched.challenge_message.encode("utf-8")),
                *response_attributes,
            )
            code = RadiusCode.ACCESS_CHALLENGE
            state_status = "issued"
            self._challenges += 1
        elif outcome == "accept":
            code = RadiusCode.ACCESS_ACCEPT
        else:
            code = RadiusCode.ACCESS_REJECT
        response = encode_response(
            code,
            packet.identifier,
            packet.authenticator,
            tuple(response_attributes),
            client.shared_secret,
            include_message_authenticator=True,
            message_authenticator_first=True,
        )
        return response, {
            "policy_invoked": True,
            "accounting_invoked": False,
            "matched_rule_id": None if matched is None else matched.rule_id,
            "decision": outcome,
            "decision_trace": (
                *evaluations,
                f"authentication={authentication}:{'valid' if authenticated else 'invalid'}",
            ),
            "username_sha256": hashlib.sha256(username.encode()).hexdigest() if username else None,
            "state_status": state_status,
        }

    def _process_accounting(
        self, packet: RadiusPacket, client: RadiusClientBinding
    ) -> tuple[bytes, dict[str, object]]:
        status = _integer_value(packet, 40)
        event = {1: "start", 2: "stop", 3: "interim"}.get(status)
        session = _text_value(packet, 44)
        username = _text_value(packet, 1)
        if event is None or not session:
            raise RadiusCodecError(
                "radius_accounting_fields", "Accounting requires status type and session ID"
            )
        correlation = f"{client.client_id}|{username}|{session}"
        current = self._accounting_states.get(correlation)
        if event == "start":
            if current is None:
                self._accounting_states[correlation] = "started"
                self._accounting_records += 1
        elif current is not None:
            if event == "interim" or current != "stopped":
                self._accounting_states[correlation] = "stopped" if event == "stop" else "started"
                self._accounting_records += 1
        if correlation in self._accounting_states:
            self._accounting_states.move_to_end(correlation)
        while len(self._accounting_states) > self.safety_policy.max_state_entries:
            self._accounting_states.popitem(last=False)
        response = encode_response(
            RadiusCode.ACCOUNTING_RESPONSE,
            packet.identifier,
            packet.authenticator,
            (),
            client.shared_secret,
            include_message_authenticator=True,
            message_authenticator_first=True,
        )
        return response, {
            "policy_invoked": False,
            "accounting_invoked": True,
            "decision": "recorded",
            "username_sha256": hashlib.sha256(username.encode()).hexdigest() if username else None,
            "accounting_event": event,
            "accounting_session_sha256": hashlib.sha256(correlation.encode()).hexdigest(),
        }

    def _send_or_schedule(
        self, response: bytes, endpoint: tuple[str, int], client: RadiusClientBinding, sequence: int
    ) -> None:
        delay = (
            self.fault_profile.primary_delay_seconds
            if client.role == "primary"
            else self.fault_profile.secondary_delay_seconds
        )
        if delay <= 0:
            if self._transport is not None:
                self._transport.sendto(response, endpoint)
                self._sent += 1
            return
        task = asyncio.create_task(
            self._delayed_send(response, endpoint, delay), name=f"radius-response-{sequence}"
        )
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _delayed_send(self, response: bytes, endpoint: tuple[str, int], delay: float) -> None:
        await asyncio.sleep(delay)
        if not self._closed and self._transport is not None:
            self._transport.sendto(response, endpoint)
            self._sent += 1

    def _rate_allowed(self, client_id: str, now_ns: int) -> bool:
        window = self._rate_windows.setdefault(client_id, deque())
        cutoff = now_ns - 1_000_000_000
        while window and window[0] <= cutoff:
            window.popleft()
        limit = max(1, math.floor(self.safety_policy.max_rate_per_second))
        if len(window) >= limit:
            return False
        window.append(now_ns)
        return True

    def _purge(self, now_ns: int) -> None:
        for key in tuple(self._duplicates):
            if self._duplicates[key].expires_ns <= now_ns:
                del self._duplicates[key]
        for key in tuple(self._states):
            if self._states[key].expires_ns <= now_ns:
                del self._states[key]

    @staticmethod
    def _duplicate_key(client: RadiusClientBinding, packet: RadiusPacket, packet_hash: str) -> str:
        return hashlib.sha256(
            f"{client.client_id}|{packet.code.value}|{packet.identifier}|{packet.authenticator.hex()}|{packet_hash}".encode()
        ).hexdigest()

    def _record_basic(
        self,
        sequence: int,
        client: RadiusClientBinding | None,
        endpoint: tuple[str, int],
        packet: RadiusPacket | None,
        disposition: RadiusDisposition,
        reason: str,
        raw: bytes,
        received_ns: int,
    ) -> None:
        self._record_packet(
            sequence,
            client,
            endpoint,
            packet,
            RadiusAuthenticatorStatus.NOT_PRESENT,
            RadiusAuthenticatorStatus.NOT_PRESENT,
            disposition,
            reason,
            raw,
            None,
            received_ns,
        )

    def _record_packet(
        self,
        sequence: int,
        client: RadiusClientBinding | None,
        endpoint: tuple[str, int],
        packet: RadiusPacket | None,
        ra_status: RadiusAuthenticatorStatus,
        ma_status: RadiusAuthenticatorStatus,
        disposition: RadiusDisposition,
        reason: str,
        raw: bytes,
        response: bytes | None,
        received_ns: int,
        *,
        duplicate: bool = False,
        logical_key: str | None = None,
        policy_invoked: bool = False,
        accounting_invoked: bool = False,
        matched_rule_id: str | None = None,
        decision: str | None = None,
        decision_trace: tuple[str, ...] = (),
        username_sha256: str | None = None,
        state_status: str | None = None,
        accounting_event: str | None = None,
        accounting_session_sha256: str | None = None,
    ) -> None:
        if len(self.ledger) >= self.safety_policy.max_ledger_entries:
            return
        packet_hash = hashlib.sha256(raw).hexdigest()
        attributes = (
            ()
            if packet is None
            else tuple(
                _attribute_label(item.type, item.vendor_id, item.vendor_type, len(item.value))
                for item in packet.attributes
            )
        )
        delay = (
            0.0
            if client is None
            else (
                self.fault_profile.primary_delay_seconds
                if client.role == "primary"
                else self.fault_profile.secondary_delay_seconds
            )
        )
        self.ledger.append(
            RadiusLedgerEntry(
                sequence=sequence,
                client_id=None if client is None else client.client_id,
                client_endpoint=endpoint,
                client_role=None if client is None else client.role,
                failover_group=None if client is None else client.failover_group,
                code=None if packet is None else packet.code.name.lower(),
                identifier=None if packet is None else packet.identifier,
                request_authenticator_status=ra_status,
                message_authenticator_status=ma_status,
                disposition=disposition,
                reason=reason,
                request_sha256=packet_hash,
                response_sha256=None if response is None else hashlib.sha256(response).hexdigest(),
                packet_identity_sha256=packet_hash,
                logical_request_key=logical_key,
                duplicate=duplicate,
                policy_invoked=policy_invoked,
                accounting_invoked=accounting_invoked,
                matched_rule_id=matched_rule_id,
                decision=decision,
                decision_trace=decision_trace,
                username_sha256=username_sha256,
                state_status=state_status,
                accounting_event=accounting_event,
                accounting_session_sha256=accounting_session_sha256,
                attribute_summary=attributes,
                injected_delay_ns=round(delay * 1_000_000_000),
                received_ns=received_ns,
                completed_ns=int(self._clock_ns()),
                policy_sha256=self.policy_set.profile_sha256,
                dictionary_sha256=self.policy_set.dictionary.profile_sha256,
                fault_profile_sha256=self.fault_profile.profile_sha256,
            )
        )


def _text_value(packet: RadiusPacket, attribute_type: int) -> str:
    values = packet.values(attribute_type)
    if not values:
        return ""
    if len(values) != 1:
        raise RadiusCodecError(
            "radius_attribute_duplicate", f"attribute {attribute_type} must be singular"
        )
    try:
        value = values[0].decode("utf-8")
    except UnicodeDecodeError as cause:
        raise RadiusCodecError("radius_text", f"attribute {attribute_type} is not UTF-8") from cause
    if any(ord(item) < 0x20 and item not in "\t" for item in value):
        raise RadiusCodecError("radius_text", f"attribute {attribute_type} contains controls")
    return value


def _ipv4_value(packet: RadiusPacket, attribute_type: int) -> str:
    values = packet.values(attribute_type)
    return "" if not values else decode_ipv4(values[0])


def _integer_value(packet: RadiusPacket, attribute_type: int) -> int | None:
    values = packet.values(attribute_type)
    return None if not values else decode_integer(values[0])


def _attribute_label(
    attribute_type: int, vendor_id: int | None, vendor_type: int | None, length: int
) -> str:
    if vendor_id is not None:
        return f"26:{vendor_id}:{vendor_type}:{length}"
    return f"{attribute_type}:{length}"
