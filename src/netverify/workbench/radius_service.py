"""Product-facing loopback RADIUS AAA, NAS, and Dynamic Authorization workflows."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import os
import socket
import struct
import threading
import time
from collections.abc import Coroutine
from concurrent.futures import Future
from dataclasses import asdict, dataclass
from enum import Enum
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from netverify.engine import ProjectDeviceService
from netverify.radius import (
    RadiusAccessRequest,
    RadiusAccessRule,
    RadiusAccountingRequest,
    RadiusAuthenticatorStatus,
    RadiusClientBinding,
    RadiusCoaAction,
    RadiusCoaAttribute,
    RadiusCoaConfig,
    RadiusCoaOriginator,
    RadiusCoaPlan,
    RadiusCoaRequest,
    RadiusCode,
    RadiusDictionaryEntry,
    RadiusDictionaryMetadata,
    RadiusFaultProfile,
    RadiusGenerator,
    RadiusGeneratorConfig,
    RadiusGeneratorPlan,
    RadiusPolicySet,
    RadiusServer,
    RadiusServerConfig,
    RadiusUser,
    decode_packet,
    encode_attribute,
    encode_response,
    sign_radius_coa_safety_policy,
    sign_radius_generator_safety_policy,
    sign_radius_safety_policy,
    verify_message_authenticator,
    verify_request_authenticator,
)
from netverify.security import (
    CredentialKind,
    EvidenceProtectionService,
    InteractiveCredentialVault,
    SecretAccessGrant,
    SecretAccessPurpose,
    SecretValue,
    VaultAccessPurpose,
)
from netverify.storage import new_uuid7

from .netconf_service import WorkbenchServiceError

_RECEIPT_SCHEMA = "radius-workbench-receipt/v1"
_EVIDENCE_SCHEMA = "radius-workbench-evidence/v1"
_MAX_RECEIPTS = 10_000
_MAX_LEDGER_ITEMS = 200
_SECRET_POLICY_ID = "workbench-radius-secret/v1"


class _AsyncRuntime:
    def __init__(self) -> None:
        self._ready = threading.Event()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread = threading.Thread(
            target=self._run,
            name="netverify-radius-runtime",
            daemon=True,
        )
        self._thread.start()
        if not self._ready.wait(timeout=5):
            raise RuntimeError("RADIUS async runtime did not start")

    def submit(self, operation: Coroutine[Any, Any, Any], *, timeout: float = 45.0) -> Any:
        loop = self._loop
        if loop is None or not loop.is_running():
            operation.close()
            raise RuntimeError("RADIUS async runtime is not running")
        future: Future[Any] = asyncio.run_coroutine_threadsafe(operation, loop)
        return future.result(timeout=timeout)

    def close(self) -> None:
        loop = self._loop
        if loop is None:
            return
        loop.call_soon_threadsafe(loop.stop)
        self._thread.join(timeout=5)
        self._loop = None

    def _run(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop
        self._ready.set()
        try:
            loop.run_forever()
        finally:
            pending = asyncio.all_tasks(loop)
            for task in pending:
                task.cancel()
            if pending:
                loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
            loop.close()


class _ReceiptStore:
    def __init__(self, root: Path) -> None:
        self._root = root.resolve()
        self._root.mkdir(parents=True, exist_ok=True)

    def save(self, receipt: dict[str, object]) -> None:
        receipt_id = _text(receipt.get("receipt_id"), "receipt_id")
        path = self._path(receipt_id)
        temporary = path.with_name(f"{path.name}.{os.getpid()}.partial")
        temporary.write_bytes(_canonical_json(receipt))
        os.replace(temporary, path)

    def get(self, receipt_id: str) -> dict[str, Any]:
        try:
            payload = json.loads(self._path(receipt_id).read_text(encoding="utf-8"))
        except FileNotFoundError as cause:
            raise WorkbenchServiceError(
                "RADIUS_RECEIPT_NOT_FOUND", "RADIUS 실행 기록을 찾을 수 없습니다.", status=404
            ) from cause
        except (OSError, UnicodeError, json.JSONDecodeError) as cause:
            raise WorkbenchServiceError(
                "RADIUS_RECEIPT_INVALID", "RADIUS 실행 기록을 읽을 수 없습니다."
            ) from cause
        if not isinstance(payload, dict) or payload.get("schema_version") != _RECEIPT_SCHEMA:
            raise WorkbenchServiceError(
                "RADIUS_RECEIPT_INVALID", "RADIUS 실행 기록 형식이 올바르지 않습니다."
            )
        return payload

    def list(self, project_id: str | None) -> tuple[dict[str, Any], ...]:
        records: list[dict[str, Any]] = []
        for path in self._root.glob("*.json"):
            if len(records) >= _MAX_RECEIPTS:
                break
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, UnicodeError, json.JSONDecodeError):
                continue
            if not isinstance(payload, dict) or payload.get("schema_version") != _RECEIPT_SCHEMA:
                continue
            if project_id is None or payload.get("project_id") == project_id:
                records.append(payload)
        records.sort(key=lambda item: int(item.get("ended_at_ns", 0)), reverse=True)
        return tuple(records)

    def _path(self, receipt_id: str) -> Path:
        if not receipt_id or any(character not in "0123456789abcdef-" for character in receipt_id):
            raise WorkbenchServiceError(
                "RADIUS_RECEIPT_ID_INVALID", "RADIUS 실행 기록 ID가 올바르지 않습니다."
            )
        path = (self._root / f"{receipt_id}.json").resolve()
        if path.parent != self._root:
            raise WorkbenchServiceError(
                "RADIUS_RECEIPT_ID_INVALID", "RADIUS 실행 기록 경로가 올바르지 않습니다."
            )
        return path


@dataclass(slots=True)
class _ServerRecord:
    server_id: str
    project_id: str
    credential_ref_id: str
    username: str
    started_at_ns: int
    server: RadiusServer


@dataclass(slots=True)
class _PeerRecord:
    peer_id: str
    project_id: str
    credential_ref_id: str
    started_at_ns: int
    protocol: _DynamicAuthorizationPeer
    transport: asyncio.DatagramTransport
    endpoint: tuple[str, int]


class _DynamicAuthorizationPeer(asyncio.DatagramProtocol):
    """Bounded loopback RFC 5176 ACK/NAK peer used by the interactive lab."""

    def __init__(self, shared_secret: SecretValue, *, outcome: str, error_cause: int) -> None:
        self.shared_secret = shared_secret
        self.outcome = outcome
        self.error_cause = error_cause
        self.transport: asyncio.DatagramTransport | None = None
        self.ledger: list[dict[str, object]] = []
        self.cache: dict[str, bytes] = {}
        self.received = 0
        self.sent = 0
        self.invalid = 0

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        raw = bytes(data)
        observed_ns = time.time_ns()
        self.received += 1
        request_hash = hashlib.sha256(raw).hexdigest()
        cached = self.cache.get(request_hash)
        if cached is not None:
            if self.transport is not None:
                self.transport.sendto(cached, addr)
                self.sent += 1
            self._record(raw, cached, addr, "duplicate_ack", observed_ns)
            return
        try:
            packet = decode_packet(raw)
            valid_code = packet.code in {RadiusCode.COA_REQUEST, RadiusCode.DISCONNECT_REQUEST}
            authenticator = verify_request_authenticator(raw, self.shared_secret)
            message_authenticator = verify_message_authenticator(
                raw,
                self.shared_secret,
                zero_packet_authenticator=True,
            )
            if (
                not valid_code
                or authenticator is not RadiusAuthenticatorStatus.VALID
                or message_authenticator is not RadiusAuthenticatorStatus.VALID
            ):
                raise ValueError("request_authentication")
            if packet.code is RadiusCode.COA_REQUEST:
                response_code = (
                    RadiusCode.COA_ACK if self.outcome == "ack" else RadiusCode.COA_NAK
                )
            else:
                response_code = (
                    RadiusCode.DISCONNECT_ACK
                    if self.outcome == "ack"
                    else RadiusCode.DISCONNECT_NAK
                )
            attributes = (
                ()
                if self.outcome == "ack"
                else (encode_attribute(101, struct.pack("!I", self.error_cause)),)
            )
            response = encode_response(
                response_code,
                packet.identifier,
                packet.authenticator,
                attributes,
                self.shared_secret,
                include_message_authenticator=True,
            )
        except Exception:
            self.invalid += 1
            self._record(raw, None, addr, "silent_discard", observed_ns)
            return
        self.cache[request_hash] = response
        if self.transport is not None:
            self.transport.sendto(response, addr)
            self.sent += 1
        self._record(raw, response, addr, self.outcome, observed_ns)

    def _record(
        self,
        request: bytes,
        response: bytes | None,
        addr: tuple[str, int],
        disposition: str,
        observed_ns: int,
    ) -> None:
        self.ledger.append(
            {
                "sequence": self.received,
                "client_endpoint": [str(addr[0]), int(addr[1])],
                "request_sha256": hashlib.sha256(request).hexdigest(),
                "response_sha256": (
                    None if response is None else hashlib.sha256(response).hexdigest()
                ),
                "request_bytes": len(request),
                "response_bytes": 0 if response is None else len(response),
                "disposition": disposition,
                "observed_ns": observed_ns,
            }
        )
        if len(self.ledger) > _MAX_LEDGER_ITEMS:
            del self.ledger[: len(self.ledger) - _MAX_LEDGER_ITEMS]


class RadiusWorkbenchService:
    """Own loopback RADIUS AAA servers, NAS traffic, CoA peers, and evidence."""

    def __init__(
        self,
        inventory: ProjectDeviceService,
        vault: InteractiveCredentialVault,
        protection: EvidenceProtectionService,
        receipts_root: Path,
    ) -> None:
        self._inventory = inventory
        self._vault = vault
        self._protection = protection
        self._receipts = _ReceiptStore(receipts_root)
        self._async = _AsyncRuntime()
        self._servers: dict[str, _ServerRecord] = {}
        self._peers: dict[str, _PeerRecord] = {}
        self._closed = False

    def create_shared_secret_credential(
        self, *, label: str, shared_secret: str
    ) -> dict[str, object]:
        label = _text(label, "label")
        shared_secret = _text(shared_secret, "shared_secret")
        if len(shared_secret.encode("utf-8")) > 255:
            raise WorkbenchServiceError(
                "RADIUS_SHARED_SECRET_INVALID", "RADIUS 공유 비밀이 너무 깁니다."
            )
        credential_id = new_uuid7()
        secret = SecretValue(shared_secret)
        try:
            metadata = self._vault.create(
                credential_id,
                kind=CredentialKind.RADIUS_SHARED_SECRET,
                label=label,
                public_fields={},
                secret_fields={"shared_secret": secret},
            )
        finally:
            secret.clear()
        return {
            "credential_id": metadata.credential_id,
            "kind": metadata.kind.value,
            "label": metadata.label,
            "version": metadata.version,
        }

    def start_server(
        self,
        *,
        project_id: str,
        bind_host: str,
        client_cidr: str,
        port: int,
        credential_ref_id: str,
        username: str,
        password: str,
        default_outcome: str,
        lease_seconds: int,
        max_requests_per_second: float,
        max_packets: int,
        primary_delay_ms: float,
        drop_every_n: int,
        lab_opt_in: bool,
    ) -> dict[str, object]:
        self._require_open()
        self._project(project_id)
        bind_host = _listener_address(bind_host)
        client_cidr = _allowed_client_cidr(client_cidr)
        if not lab_opt_in:
            raise WorkbenchServiceError(
                "RADIUS_LAB_OPT_IN_REQUIRED", "RADIUS/UDP 로컬 Lab 실행 동의가 필요합니다."
            )
        if port in {1812, 1813}:
            raise WorkbenchServiceError(
                "RADIUS_WELL_KNOWN_PORT_PREFLIGHT_REQUIRED",
                "로컬 작업대에서는 권한 충돌을 피하기 위해 자동 할당 포트를 사용하세요.",
            )
        if default_outcome not in {"accept", "reject"}:
            raise WorkbenchServiceError(
                "RADIUS_POLICY_INVALID", "기본 Access 결과는 accept 또는 reject여야 합니다."
            )
        if not 1 <= lease_seconds <= 86_400 or not 1 <= max_packets <= 100_000:
            raise WorkbenchServiceError(
                "RADIUS_LIMIT_INVALID", "RADIUS lease 또는 패킷 제한이 올바르지 않습니다."
            )
        if not 0 < max_requests_per_second <= 10_000:
            raise WorkbenchServiceError(
                "RADIUS_RATE_INVALID", "RADIUS 요청 제한은 0보다 크고 10,000 이하여야 합니다."
            )
        username = _text(username, "username")
        password = _text(password, "password")
        shared_secret = self._resolve_secret(credential_ref_id)
        user_password = SecretValue(password)
        dictionary = _dictionary()
        signer = Ed25519PrivateKey.generate()
        now_ns = time.time_ns()
        fault = RadiusFaultProfile(
            primary_delay_seconds=primary_delay_ms / 1_000,
            drop_primary_every_n=drop_every_n,
        )
        try:
            user = RadiusUser.from_secret(
                username,
                user_password,
                groups=("lab-users",),
                enable_chap=True,
            )
            policy = RadiusPolicySet(
                clients=(
                    RadiusClientBinding(
                        "workbench-nas",
                        (client_cidr,),
                        f"vault://interactive/{credential_ref_id}",
                        shared_secret,
                    ),
                ),
                users=(user,),
                access_rules=(
                    RadiusAccessRule(
                        "configured-user",
                        default_outcome,
                        users=(username,),
                    ),
                    RadiusAccessRule("default-reject", "reject"),
                ),
                dictionary=dictionary,
            )
            safety = sign_radius_safety_policy(
                policy_id=f"workbench-radius-server-{new_uuid7()}",
                listener_host=bind_host,
                listener_port=port,
                client_cidrs=(client_cidr,),
                secret_policy_id=_SECRET_POLICY_ID,
                aaa_policy_sha256=policy.profile_sha256,
                dictionary_sha256=dictionary.profile_sha256,
                fault_profile_sha256=fault.profile_sha256,
                firewall_scope_id="interactive-lab",
                max_rate_per_second=max_requests_per_second,
                max_packets=max_packets,
                max_packet_bytes=4095,
                max_cache_entries=min(max_packets, 4096),
                max_state_entries=min(max_packets, 4096),
                max_ledger_entries=min(max_packets, 10_000),
                lease_id=new_uuid7(),
                issued_at_ns=now_ns - 1_000_000_000,
                expires_at_ns=now_ns + lease_seconds * 1_000_000_000,
                private_key=signer,
            )
            server = RadiusServer(
                RadiusServerConfig(bind_host, port, _SECRET_POLICY_ID),
                policy,
                safety,
                signer.public_key(),
                fault_profile=fault,
            )
            return self._async.submit(
                self._start_server_async(
                    project_id,
                    credential_ref_id,
                    username,
                    server,
                )
            )
        except WorkbenchServiceError:
            shared_secret.clear()
            raise
        except Exception as cause:
            shared_secret.clear()
            raise _service_error(cause, "RADIUS_SERVER_START_FAILED") from cause
        finally:
            user_password.clear()

    async def _start_server_async(
        self,
        project_id: str,
        credential_ref_id: str,
        username: str,
        server: RadiusServer,
    ) -> dict[str, object]:
        await server.start()
        record = _ServerRecord(
            new_uuid7(), project_id, credential_ref_id, username, time.time_ns(), server
        )
        self._servers[record.server_id] = record
        return _server_json(record)

    def list_servers(self, project_id: str) -> tuple[dict[str, object], ...]:
        self._require_open()
        self._project(project_id)
        return self._async.submit(self._list_servers_async(project_id))

    async def _list_servers_async(self, project_id: str) -> tuple[dict[str, object], ...]:
        return tuple(
            _server_json(record)
            for record in self._servers.values()
            if record.project_id == project_id
        )

    def stop_server(self, server_id: str) -> dict[str, object]:
        self._require_open()
        return self._async.submit(self._stop_server_async(_text(server_id, "server_id")))

    async def _stop_server_async(self, server_id: str) -> dict[str, object]:
        try:
            record = self._servers.pop(server_id)
        except KeyError as cause:
            raise WorkbenchServiceError(
                "RADIUS_SERVER_NOT_FOUND", "실행 중인 RADIUS 서버를 찾을 수 없습니다.", status=404
            ) from cause
        snapshot = _server_json(record)
        await record.server.close()
        _clear_server_secrets(record.server)
        return {**snapshot, "state": "STOPPED"}

    def start_peer(
        self,
        *,
        project_id: str,
        port: int,
        credential_ref_id: str,
        outcome: str,
        error_cause: int,
        lab_opt_in: bool,
    ) -> dict[str, object]:
        self._require_open()
        self._project(project_id)
        if not lab_opt_in:
            raise WorkbenchServiceError(
                "RADIUS_COA_LAB_OPT_IN_REQUIRED", "CoA/Disconnect 로컬 Lab 실행 동의가 필요합니다."
            )
        if port == 3799:
            raise WorkbenchServiceError(
                "RADIUS_COA_WELL_KNOWN_PORT_PREFLIGHT_REQUIRED",
                "로컬 작업대에서는 권한 충돌을 피하기 위해 자동 할당 포트를 사용하세요.",
            )
        if outcome not in {"ack", "nak"} or not 0 <= error_cause <= 0xFFFFFFFF:
            raise WorkbenchServiceError(
                "RADIUS_COA_PEER_INVALID", "CoA 피어 결과 또는 Error-Cause가 올바르지 않습니다."
            )
        secret = self._resolve_secret(credential_ref_id)
        try:
            return self._async.submit(
                self._start_peer_async(
                    project_id, port, credential_ref_id, secret, outcome, error_cause
                )
            )
        except Exception as cause:
            secret.clear()
            raise _service_error(cause, "RADIUS_COA_PEER_START_FAILED") from cause

    async def _start_peer_async(
        self,
        project_id: str,
        port: int,
        credential_ref_id: str,
        shared_secret: SecretValue,
        outcome: str,
        error_cause: int,
    ) -> dict[str, object]:
        protocol = _DynamicAuthorizationPeer(
            shared_secret,
            outcome=outcome,
            error_cause=error_cause,
        )
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: protocol,
            local_addr=("127.0.0.1", port),
            family=socket.AF_INET,
        )
        host, bound_port = transport.get_extra_info("sockname")[:2]
        record = _PeerRecord(
            new_uuid7(),
            project_id,
            credential_ref_id,
            time.time_ns(),
            protocol,
            transport,
            (str(ipaddress.ip_address(host)), int(bound_port)),
        )
        self._peers[record.peer_id] = record
        return _peer_json(record)

    def list_peers(self, project_id: str) -> tuple[dict[str, object], ...]:
        self._require_open()
        self._project(project_id)
        return self._async.submit(self._list_peers_async(project_id))

    async def _list_peers_async(self, project_id: str) -> tuple[dict[str, object], ...]:
        return tuple(
            _peer_json(record)
            for record in self._peers.values()
            if record.project_id == project_id
        )

    def stop_peer(self, peer_id: str) -> dict[str, object]:
        self._require_open()
        return self._async.submit(self._stop_peer_async(_text(peer_id, "peer_id")))

    async def _stop_peer_async(self, peer_id: str) -> dict[str, object]:
        try:
            record = self._peers.pop(peer_id)
        except KeyError as cause:
            raise WorkbenchServiceError(
                "RADIUS_COA_PEER_NOT_FOUND", "실행 중인 CoA 피어를 찾을 수 없습니다.", status=404
            ) from cause
        snapshot = _peer_json(record)
        record.transport.close()
        await asyncio.sleep(0)
        record.protocol.shared_secret.clear()
        return {**snapshot, "state": "STOPPED"}

    def run_nas(
        self,
        *,
        project_id: str,
        destination_port: int,
        credential_ref_id: str,
        action: str,
        username: str,
        password: str,
        auth_method: str,
        accounting_event: str,
        session_id: str,
        count: int,
        requests_per_second: float,
        duplicate_count: int,
        timeout_seconds: float,
        seed: int,
        lab_opt_in: bool,
    ) -> dict[str, object]:
        self._require_open()
        self._project(project_id)
        if not lab_opt_in:
            raise WorkbenchServiceError(
                "RADIUS_GENERATOR_LAB_OPT_IN_REQUIRED",
                "RADIUS NAS 로컬 Lab 전송 동의가 필요합니다.",
            )
        if action not in {"access", "accounting"}:
            raise WorkbenchServiceError(
                "RADIUS_ACTION_INVALID", "NAS 작업 유형이 올바르지 않습니다."
            )
        if not 1 <= destination_port <= 65_535 or not 1 <= count <= 100:
            raise WorkbenchServiceError(
                "RADIUS_GENERATOR_LIMIT_INVALID",
                "대상 포트 또는 개수가 올바르지 않습니다.",
            )
        if not 0 < requests_per_second <= 500 or not 0 <= duplicate_count <= 16:
            raise WorkbenchServiceError(
                "RADIUS_GENERATOR_LIMIT_INVALID",
                "속도 또는 중복 횟수가 올바르지 않습니다.",
            )
        if not 0.05 <= timeout_seconds <= 10:
            raise WorkbenchServiceError("RADIUS_TIMEOUT_INVALID", "Timeout은 0.05~10초여야 합니다.")
        username = _text(username, "username")
        shared_secret = self._resolve_secret(credential_ref_id)
        access_password: SecretValue | None = None
        try:
            if action == "access":
                if auth_method not in {"pap", "chap"}:
                    raise WorkbenchServiceError(
                        "RADIUS_AUTH_METHOD_INVALID", "Access 인증은 PAP 또는 CHAP이어야 합니다."
                    )
                access_password = SecretValue(_text(password, "password"))
                request = RadiusAccessRequest(
                    "workbench-access",
                    username,
                    auth_method,
                    access_password,
                    "ephemeral://workbench/radius-user-password",
                    service_type=1,
                    nas_identifier="netverify-workbench",
                    duplicate_count=duplicate_count,
                )
            else:
                request = RadiusAccountingRequest(
                    "workbench-accounting",
                    username,
                    accounting_event,
                    _text(session_id, "session_id"),
                    duplicate_count=duplicate_count,
                )
            plan = RadiusGeneratorPlan(seed, count, requests_per_second, (request,))
            dictionary = _dictionary()
            signer = Ed25519PrivateKey.generate()
            now_ns = time.time_ns()
            packet_limit = count * (duplicate_count + 1) * (2 if action == "access" else 1)
            safety = sign_radius_generator_safety_policy(
                policy_id=f"workbench-radius-generator-{new_uuid7()}",
                destination_host="127.0.0.1",
                destination_port=destination_port,
                destination_cidrs=("127.0.0.0/8",),
                secret_policy_id=_SECRET_POLICY_ID,
                dictionary_sha256=dictionary.profile_sha256,
                max_workflows=count,
                max_packets=max(packet_limit, 1),
                max_requests_per_second=requests_per_second,
                max_duration_seconds=min(
                    30.0,
                    max(2.0, count / requests_per_second + timeout_seconds + 1),
                ),
                max_response_bytes=4095,
                max_retries=0,
                lease_id=new_uuid7(),
                issued_at_ns=now_ns - 1_000_000_000,
                expires_at_ns=now_ns + 60_000_000_000,
                private_key=signer,
            )
            generator = RadiusGenerator(
                RadiusGeneratorConfig(
                    destination_host="127.0.0.1",
                    destination_port=destination_port,
                    local_host="127.0.0.1",
                    secret_policy_id=_SECRET_POLICY_ID,
                    secret_reference=f"vault://interactive/{credential_ref_id}",
                    shared_secret=shared_secret,
                    dictionary=dictionary,
                    response_timeout_seconds=timeout_seconds,
                    max_challenge_rounds=2,
                ),
                safety,
                signer.public_key(),
            )
            started_at_ns = time.time_ns()
            result = self._async.submit(
                generator.run(plan),
                timeout=min(45.0, safety.max_duration_seconds + 10),
            )
            ended_at_ns = time.time_ns()
            result_json = _json_value(asdict(result))
            return self._commit_receipt(
                project_id=project_id,
                endpoint=f"127.0.0.1:{destination_port}",
                operation=action,
                status="PASSED",
                request={
                    "action": action,
                    "username_sha256": hashlib.sha256(username.encode()).hexdigest(),
                    "auth_method": auth_method if action == "access" else None,
                    "accounting_event": accounting_event if action == "accounting" else None,
                    "session_id_sha256": (
                        hashlib.sha256(session_id.encode()).hexdigest()
                        if action == "accounting"
                        else None
                    ),
                    "count": count,
                    "requests_per_second": requests_per_second,
                    "duplicate_count": duplicate_count,
                    "seed": seed,
                },
                result={
                    "generator": result_json,
                    "plan": _json_value(plan.manifest),
                    "started_at_ns": started_at_ns,
                    "ended_at_ns": ended_at_ns,
                },
            )
        except WorkbenchServiceError:
            raise
        except Exception as cause:
            raise _service_error(cause, "RADIUS_GENERATOR_FAILED") from cause
        finally:
            shared_secret.clear()
            if access_password is not None:
                access_password.clear()

    def run_coa(
        self,
        *,
        project_id: str,
        destination_port: int,
        credential_ref_id: str,
        action: str,
        selector_name: str,
        selector_value: str,
        duplicate_count: int,
        replay_count: int,
        requests_per_second: float,
        timeout_seconds: float,
        seed: int,
        lab_opt_in: bool,
    ) -> dict[str, object]:
        self._require_open()
        self._project(project_id)
        if not lab_opt_in:
            raise WorkbenchServiceError(
                "RADIUS_COA_LAB_OPT_IN_REQUIRED", "CoA/Disconnect 로컬 Lab 전송 동의가 필요합니다."
            )
        if action not in {"coa", "disconnect"}:
            raise WorkbenchServiceError(
                "RADIUS_COA_ACTION_INVALID", "CoA 작업 유형이 올바르지 않습니다."
            )
        if selector_name not in {"User-Name", "Acct-Session-Id", "NAS-Identifier"}:
            raise WorkbenchServiceError(
                "RADIUS_COA_SELECTOR_INVALID", "세션 선택 속성이 올바르지 않습니다."
            )
        if (
            not 1 <= destination_port <= 65_535
            or not 0 <= duplicate_count <= 16
            or not 0 <= replay_count <= 16
        ):
            raise WorkbenchServiceError(
                "RADIUS_COA_LIMIT_INVALID", "CoA 대상 또는 반복 제한이 올바르지 않습니다."
            )
        if not 0 < requests_per_second <= 500 or not 0.05 <= timeout_seconds <= 10:
            raise WorkbenchServiceError(
                "RADIUS_COA_LIMIT_INVALID", "CoA 속도 또는 Timeout이 올바르지 않습니다."
            )
        shared_secret = self._resolve_secret(credential_ref_id)
        try:
            request = RadiusCoaRequest(
                "workbench-dynamic-authorization",
                RadiusCoaAction(action),
                (RadiusCoaAttribute(selector_name, _text(selector_value, "selector_value")),),
                duplicate_count=duplicate_count,
                replay_count=replay_count,
            )
            plan = RadiusCoaPlan(seed, requests_per_second, (request,))
            dictionary = _dictionary()
            aaa_policy_sha256 = hashlib.sha256(b"workbench-radius-coa-peer/v1").hexdigest()
            signer = Ed25519PrivateKey.generate()
            now_ns = time.time_ns()
            packet_limit = 1 + duplicate_count + replay_count
            safety = sign_radius_coa_safety_policy(
                policy_id=f"workbench-radius-coa-{new_uuid7()}",
                destination_host="127.0.0.1",
                destination_port=destination_port,
                destination_cidrs=("127.0.0.0/8",),
                local_host="127.0.0.1",
                secret_policy_id=_SECRET_POLICY_ID,
                dictionary_sha256=dictionary.profile_sha256,
                plan_sha256=plan.plan_sha256,
                aaa_policy_sha256=aaa_policy_sha256,
                fail_mode_intent="fail_closed",
                allowed_actions=(action,),
                max_packets=max(packet_limit, 1),
                max_requests_per_second=requests_per_second,
                max_duration_seconds=min(30.0, max(2.0, timeout_seconds + 1)),
                max_response_bytes=4095,
                max_retries=0,
                lease_id=new_uuid7(),
                issued_at_ns=now_ns - 1_000_000_000,
                expires_at_ns=now_ns + 60_000_000_000,
                private_key=signer,
            )
            originator = RadiusCoaOriginator(
                RadiusCoaConfig(
                    destination_host="127.0.0.1",
                    destination_port=destination_port,
                    local_host="127.0.0.1",
                    secret_policy_id=_SECRET_POLICY_ID,
                    secret_reference=f"vault://interactive/{credential_ref_id}",
                    shared_secret=shared_secret,
                    dictionary=dictionary,
                    aaa_policy_sha256=aaa_policy_sha256,
                    response_timeout_seconds=timeout_seconds,
                ),
                safety,
                signer.public_key(),
            )
            started_at_ns = time.time_ns()
            result = self._async.submit(
                originator.run(plan),
                timeout=min(45.0, safety.max_duration_seconds + 10),
            )
            ended_at_ns = time.time_ns()
            result_json = _json_value(asdict(result))
            workflows = result_json.get("workflows", []) if isinstance(result_json, dict) else []
            statuses = [item.get("status") for item in workflows if isinstance(item, dict)]
            status = "PASSED" if statuses and all(item == "ack" for item in statuses) else "FAILED"
            return self._commit_receipt(
                project_id=project_id,
                endpoint=f"127.0.0.1:{destination_port}",
                operation=action,
                status=status,
                request={
                    "action": action,
                    "selector_name": selector_name,
                    "selector_value_sha256": hashlib.sha256(selector_value.encode()).hexdigest(),
                    "duplicate_count": duplicate_count,
                    "replay_count": replay_count,
                    "requests_per_second": requests_per_second,
                    "seed": seed,
                },
                result={
                    "originator": result_json,
                    "plan": _json_value(plan.manifest),
                    "started_at_ns": started_at_ns,
                    "ended_at_ns": ended_at_ns,
                },
            )
        except WorkbenchServiceError:
            raise
        except Exception as cause:
            raise _service_error(cause, "RADIUS_COA_FAILED") from cause
        finally:
            shared_secret.clear()

    def list_receipts(self, project_id: str | None = None) -> tuple[dict[str, Any], ...]:
        return self._receipts.list(project_id)

    def receipt_evidence(self, receipt_id: str) -> dict[str, Any]:
        receipt = self._receipts.get(receipt_id)
        artifact_id = receipt.get("artifact_id")
        if not isinstance(artifact_id, str) or not artifact_id:
            raise WorkbenchServiceError(
                "RADIUS_EVIDENCE_UNAVAILABLE", "보호된 RADIUS 증적이 없습니다.", status=404
            )
        now_ns = time.time_ns()
        plaintext = self._protection.decrypt_for_access(
            artifact_id,
            SecretAccessGrant(
                grant_id=new_uuid7(),
                artifact_id=artifact_id,
                actor="interactive-workbench",
                purpose=SecretAccessPurpose.VIEW,
                issued_at_ns=now_ns,
                expires_at_ns=now_ns + 60_000_000_000,
            ),
            purpose=SecretAccessPurpose.VIEW,
        )
        try:
            payload = json.loads(plaintext)
        except (UnicodeError, json.JSONDecodeError) as cause:
            raise WorkbenchServiceError(
                "RADIUS_EVIDENCE_INVALID", "보호된 RADIUS 증적을 읽을 수 없습니다."
            ) from cause
        if not isinstance(payload, dict):
            raise WorkbenchServiceError(
                "RADIUS_EVIDENCE_INVALID", "보호된 RADIUS 증적 형식이 올바르지 않습니다."
            )
        return payload

    def close(self) -> None:
        if self._closed:
            return
        try:
            self._async.submit(self._close_all_async())
        finally:
            self._async.close()
            self._closed = True

    async def _close_all_async(self) -> None:
        for server_id in tuple(self._servers):
            await self._stop_server_async(server_id)
        for peer_id in tuple(self._peers):
            await self._stop_peer_async(peer_id)

    def _resolve_secret(self, credential_ref_id: str) -> SecretValue:
        credential_ref_id = _text(credential_ref_id, "credential_ref_id")
        try:
            resolved = self._vault.resolve(
                credential_ref_id,
                purpose=VaultAccessPurpose.RADIUS_AUTH,
            )
        except Exception as cause:
            raise _service_error(cause, "RADIUS_CREDENTIAL_RESOLVE_FAILED") from cause
        try:
            if resolved.metadata.kind is not CredentialKind.RADIUS_SHARED_SECRET:
                raise WorkbenchServiceError(
                    "RADIUS_CREDENTIAL_KIND_INVALID", "RADIUS 공유 비밀 자격증명이 아닙니다."
                )
            return resolved.take_secret("shared_secret")
        finally:
            resolved.clear()

    def _project(self, project_id: str) -> None:
        if self._inventory.get_project(_text(project_id, "project_id")) is None:
            raise WorkbenchServiceError(
                "PROJECT_NOT_FOUND", "선택한 프로젝트를 찾을 수 없습니다.", status=404
            )

    def _require_open(self) -> None:
        if self._closed:
            raise WorkbenchServiceError(
                "RADIUS_RUNTIME_CLOSED", "RADIUS 작업대가 종료되었습니다.", status=503
            )

    def _commit_receipt(
        self,
        *,
        project_id: str,
        endpoint: str,
        operation: str,
        status: str,
        request: dict[str, object],
        result: dict[str, object],
    ) -> dict[str, object]:
        started_at_ns = int(result["started_at_ns"])
        ended_at_ns = int(result["ended_at_ns"])
        receipt_id = new_uuid7()
        metadata: dict[str, object] = {
            "schema_version": _RECEIPT_SCHEMA,
            "receipt_id": receipt_id,
            "project_id": project_id,
            "device_id": None,
            "device_name": "local-radius-lab",
            "endpoint_id": None,
            "endpoint": endpoint,
            "protocol": "radius",
            "operation": operation,
            "status": status,
            "started_at_ns": started_at_ns,
            "ended_at_ns": ended_at_ns,
            "duration_ms": round((ended_at_ns - started_at_ns) / 1_000_000, 3),
            "result_sha256": hashlib.sha256(_canonical_json(result)).hexdigest(),
            "error_code": None,
            "error_message": None,
        }
        artifact_id = new_uuid7()
        try:
            self._protection.protect(
                _canonical_json({"receipt": metadata, "request": request, "result": result}),
                project_id=project_id,
                artifact_id=artifact_id,
                schema_version=_EVIDENCE_SCHEMA,
                provenance_hash=hashlib.sha256(_canonical_json(metadata)).hexdigest(),
            )
        except Exception:
            artifact_id = ""
            metadata["status"] = "INCONCLUSIVE"
            metadata["error_code"] = "RADIUS_EVIDENCE_COMMIT_FAILED"
            metadata["error_message"] = "RADIUS 실행은 끝났지만 보호 증적 저장에 실패했습니다."
        metadata["artifact_id"] = artifact_id or None
        self._receipts.save(metadata)
        return {**metadata, "result": result}


def _dictionary() -> RadiusDictionaryMetadata:
    source = b"netverify-workbench-radius-dictionary-v1"
    return RadiusDictionaryMetadata(
        version="workbench-v1",
        source="embedded-workbench-radius-dictionary",
        source_sha256=hashlib.sha256(source).hexdigest(),
        provenance="NetVerify Studio loopback RADIUS workbench",
        entries=(
            RadiusDictionaryEntry("User-Name", 1, "text"),
            RadiusDictionaryEntry("NAS-IP-Address", 4, "ipv4"),
            RadiusDictionaryEntry("Service-Type", 6, "integer"),
            RadiusDictionaryEntry("NAS-Identifier", 32, "text"),
            RadiusDictionaryEntry("Acct-Status-Type", 40, "integer"),
            RadiusDictionaryEntry("Acct-Session-Id", 44, "text"),
            RadiusDictionaryEntry("Message-Authenticator", 80, "bytes"),
            RadiusDictionaryEntry("Error-Cause", 101, "integer"),
        ),
    )


def _server_json(record: _ServerRecord) -> dict[str, object]:
    server = record.server
    return {
        "server_id": record.server_id,
        "project_id": record.project_id,
        "credential_ref_id": record.credential_ref_id,
        "username": record.username,
        "host": server.endpoint[0],
        "port": server.endpoint[1],
        "started_at_ns": record.started_at_ns,
        "state": "RUNNING",
        "protocol_security": server.protocol_security,
        "strict_profile_status": server.strict_profile_status,
        "policy_sha256": server.policy_set.profile_sha256,
        "dictionary_sha256": server.policy_set.dictionary.profile_sha256,
        "stats": _json_value(asdict(server.stats)),
        "ledger": _json_value([asdict(item) for item in server.ledger[-_MAX_LEDGER_ITEMS:]]),
    }


def _peer_json(record: _PeerRecord) -> dict[str, object]:
    protocol = record.protocol
    return {
        "peer_id": record.peer_id,
        "project_id": record.project_id,
        "credential_ref_id": record.credential_ref_id,
        "host": record.endpoint[0],
        "port": record.endpoint[1],
        "started_at_ns": record.started_at_ns,
        "state": "RUNNING",
        "outcome": protocol.outcome,
        "error_cause": protocol.error_cause,
        "stats": {
            "received": protocol.received,
            "sent": protocol.sent,
            "invalid": protocol.invalid,
            "duplicates": max(0, protocol.received - len(protocol.cache) - protocol.invalid),
        },
        "ledger": list(protocol.ledger),
    }


def _clear_server_secrets(server: RadiusServer) -> None:
    for client in server.policy_set.clients:
        client.shared_secret.clear()
    for user in server.policy_set.users:
        if user.chap_secret is not None:
            user.chap_secret.clear()


def _service_error(cause: Exception, fallback_code: str) -> WorkbenchServiceError:
    code = str(getattr(cause, "code", fallback_code)).upper()
    message = str(getattr(cause, "message", "RADIUS 작업을 완료하지 못했습니다."))
    return WorkbenchServiceError(code, message, status=502)


def _text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise WorkbenchServiceError("RADIUS_INPUT_INVALID", f"{label} 값이 올바르지 않습니다.")
    return value


def _listener_address(value: object) -> str:
    try:
        address = ipaddress.ip_address(_text(value, "bind_host"))
    except ValueError as cause:
        raise WorkbenchServiceError(
            "RADIUS_BIND_HOST_INVALID", "RADIUS 수신 주소는 단일 IP 주소여야 합니다."
        ) from cause
    if address.is_unspecified or address.is_multicast:
        raise WorkbenchServiceError(
            "RADIUS_BIND_HOST_INVALID", "RADIUS 수신 주소는 로컬 NIC의 단일 주소여야 합니다."
        )
    return str(address)


def _allowed_client_cidr(value: object) -> str:
    try:
        network = ipaddress.ip_network(_text(value, "client_cidr"), strict=False)
    except ValueError as cause:
        raise WorkbenchServiceError(
            "RADIUS_CLIENT_CIDR_INVALID", "허용 NAS CIDR 형식이 올바르지 않습니다."
        ) from cause
    if network.is_multicast:
        raise WorkbenchServiceError(
            "RADIUS_CLIENT_CIDR_INVALID", "멀티캐스트 NAS 범위는 허용하지 않습니다."
        )
    return str(network)


def _json_value(value: object) -> Any:
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, dict):
        return {str(key): _json_value(item) for key, item in value.items()}
    if isinstance(value, tuple | list):
        return [_json_value(item) for item in value]
    return value


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        _json_value(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
