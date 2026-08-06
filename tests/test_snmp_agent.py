from __future__ import annotations

import asyncio
import hashlib
import json
import socket
import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from netverify.security import SecretValue
from netverify.snmp import (
    SnmpAgentPolicyError,
    SnmpOidFixture,
    SnmpPduType,
    SnmpTarget,
    SnmpV1V2Agent,
    SnmpVarBind,
    SnmpVersion,
    UdpSnmpTransport,
    decode_message,
    encode_message,
    integer_value,
    null_value,
    octet_string_value,
    parse_oid,
    sign_agent_legacy_policy,
    unsigned_value,
)

_NOW_NS = 1_783_629_000_000_000_000
_ROOT = "1.3.6.1.4.1.55555"
_PROJECT_ROOT = Path(__file__).parents[1]
_PROFILE_PATH = Path(__file__).parent / "cases" / "snmp-agent-v1v2-profile.json"


class _Clock:
    def __init__(self) -> None:
        self.now_ns = _NOW_NS

    def __call__(self) -> int:
        return self.now_ns


def _free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as candidate:
        candidate.bind(("127.0.0.1", 0))
        return int(candidate.getsockname()[1])


class SnmpAgentTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.signer = Ed25519PrivateKey.generate()
        self.clock = _Clock()
        self.community = SecretValue("agent-community-canary")
        self.agents: list[SnmpV1V2Agent] = []
        self.temporary_directory = TemporaryDirectory()
        self.entries = {
            f"{_ROOT}.1.0": octet_string_value(b"scalar"),
            f"{_ROOT}.2.1.1.1": integer_value(11),
            f"{_ROOT}.2.1.1.2": integer_value(22),
            f"{_ROOT}.10.0": integer_value(10),
            f"{_ROOT}.11.0": integer_value(11),
            f"{_ROOT}.12.0": integer_value(12),
            f"{_ROOT}.13.0": integer_value(13),
            f"{_ROOT}.14.0": unsigned_value("COUNTER32", 2**32 - 1),
            f"{_ROOT}.15.0": integer_value(15),
        }

    async def asyncTearDown(self) -> None:
        for agent in reversed(self.agents):
            await agent.close()
        self.community.clear()
        self.temporary_directory.cleanup()

    def _policy(
        self,
        port: int,
        *,
        client_cidr: str = "127.0.0.1/32",
        max_rate_per_second: float = 100.0,
        max_response_bytes: int = 65507,
        expires_at_ns: int = _NOW_NS + 10_000_000_000,
    ):
        return sign_agent_legacy_policy(
            policy_id="agent-policy-1",
            listener_host="127.0.0.1",
            listener_port=port,
            client_cidr=client_cidr,
            allowed_versions=("v1", "v2c"),
            secret_policy_id="community-policy-1",
            max_rate_per_second=max_rate_per_second,
            max_response_bytes=max_response_bytes,
            lease_id="agent-lease-1",
            issued_at_ns=_NOW_NS - 1,
            expires_at_ns=expires_at_ns,
            private_key=self.signer,
        )

    async def _start(
        self,
        *,
        entries=None,
        fixtures=None,
        writable_oids=(),
        restart_state_policy="reset",
        state_path=None,
        policy=None,
        port=None,
    ) -> SnmpV1V2Agent:
        selected_port = port or _free_udp_port()
        agent = await SnmpV1V2Agent.start(
            entries or self.entries,
            community=self.community,
            secret_policy_id="community-policy-1",
            policy=policy or self._policy(selected_port),
            policy_public_key=self.signer.public_key(),
            writable_oids=writable_oids,
            fixtures=fixtures,
            restart_state_policy=restart_state_policy,
            state_path=state_path,
            port=selected_port,
            clock_ns=self.clock,
        )
        self.agents.append(agent)
        return agent

    async def _request(
        self,
        agent: SnmpV1V2Agent,
        *,
        version: SnmpVersion,
        pdu_type: SnmpPduType,
        oids=(),
        varbinds=None,
        error_status=0,
        error_index=0,
        timeout=0.5,
    ):
        request_varbinds = varbinds or tuple(
            SnmpVarBind(parse_oid(oid), null_value()) for oid in oids
        )
        raw = encode_message(
            version=version,
            community=self.community.reveal_bytes(),
            pdu_type=pdu_type,
            request_id=31,
            error_status=error_status,
            error_index=error_index,
            varbinds=request_varbinds,
        )
        host, port = agent.local_address
        response = await UdpSnmpTransport().request(
            raw,
            SnmpTarget(
                host,
                port,
                version,
                self.community.reveal_bytes(),
                timeout_seconds=timeout,
            ),
        )
        return decode_message(response)

    async def test_v1_v2_scalar_table_walk_bulk_and_atomic_set(self) -> None:
        writable = f"{_ROOT}.2.1.1.2"
        agent = await self._start(writable_oids=(writable,))

        v1_get = await self._request(
            agent,
            version=SnmpVersion.V1,
            pdu_type=SnmpPduType.GET_REQUEST,
            oids=(f"{_ROOT}.1.0",),
        )
        v1_next = await self._request(
            agent,
            version=SnmpVersion.V1,
            pdu_type=SnmpPduType.GET_NEXT_REQUEST,
            oids=(f"{_ROOT}.1.0",),
        )
        bulk = await self._request(
            agent,
            version=SnmpVersion.V2C,
            pdu_type=SnmpPduType.GET_BULK_REQUEST,
            oids=(f"{_ROOT}.2",),
            error_index=2,
        )
        denied_atomic_set = await self._request(
            agent,
            version=SnmpVersion.V2C,
            pdu_type=SnmpPduType.SET_REQUEST,
            varbinds=(
                SnmpVarBind(parse_oid(writable), integer_value(99)),
                SnmpVarBind(parse_oid(f"{_ROOT}.1.0"), octet_string_value(b"forbidden")),
            ),
        )
        unchanged = await self._request(
            agent,
            version=SnmpVersion.V2C,
            pdu_type=SnmpPduType.GET_REQUEST,
            oids=(writable,),
        )
        accepted_set = await self._request(
            agent,
            version=SnmpVersion.V1,
            pdu_type=SnmpPduType.SET_REQUEST,
            varbinds=(SnmpVarBind(parse_oid(writable), integer_value(99)),),
        )

        self.assertEqual(v1_get.varbinds[0].value.value, b"scalar")
        self.assertEqual(v1_next.varbinds[0].oid, parse_oid(f"{_ROOT}.2.1.1.1"))
        self.assertEqual(
            tuple(item.oid for item in bulk.varbinds),
            (parse_oid(f"{_ROOT}.2.1.1.1"), parse_oid(writable)),
        )
        self.assertEqual((denied_atomic_set.error_status, denied_atomic_set.error_index), (17, 2))
        self.assertEqual(unchanged.varbinds[0].value.value, 22)
        self.assertEqual(accepted_set.varbinds[0].value.value, 99)

    async def test_per_oid_error_delay_drop_wrong_type_counter_wrap_and_sequence(self) -> None:
        fixtures = {
            f"{_ROOT}.10.0": SnmpOidFixture(error_status=5),
            f"{_ROOT}.11.0": SnmpOidFixture(delay_seconds=0.02),
            f"{_ROOT}.12.0": SnmpOidFixture(drop=True),
            f"{_ROOT}.13.0": SnmpOidFixture(wrong_type=octet_string_value(b"wrong")),
            f"{_ROOT}.14.0": SnmpOidFixture(counter_increment=1),
            f"{_ROOT}.15.0": SnmpOidFixture(sequence=(integer_value(1), integer_value(2))),
        }
        agent = await self._start(fixtures=fixtures)

        error = await self._request(
            agent,
            version=SnmpVersion.V2C,
            pdu_type=SnmpPduType.GET_REQUEST,
            oids=(f"{_ROOT}.10.0",),
        )
        started = asyncio.get_running_loop().time()
        await self._request(
            agent,
            version=SnmpVersion.V2C,
            pdu_type=SnmpPduType.GET_REQUEST,
            oids=(f"{_ROOT}.11.0",),
        )
        elapsed = asyncio.get_running_loop().time() - started
        with self.assertRaises(TimeoutError):
            await self._request(
                agent,
                version=SnmpVersion.V2C,
                pdu_type=SnmpPduType.GET_REQUEST,
                oids=(f"{_ROOT}.12.0",),
                timeout=0.03,
            )
        wrong = await self._request(
            agent,
            version=SnmpVersion.V2C,
            pdu_type=SnmpPduType.GET_REQUEST,
            oids=(f"{_ROOT}.13.0",),
        )
        counter_first = await self._request(
            agent,
            version=SnmpVersion.V2C,
            pdu_type=SnmpPduType.GET_REQUEST,
            oids=(f"{_ROOT}.14.0",),
        )
        counter_second = await self._request(
            agent,
            version=SnmpVersion.V2C,
            pdu_type=SnmpPduType.GET_REQUEST,
            oids=(f"{_ROOT}.14.0",),
        )
        sequence = [
            (
                await self._request(
                    agent,
                    version=SnmpVersion.V2C,
                    pdu_type=SnmpPduType.GET_REQUEST,
                    oids=(f"{_ROOT}.15.0",),
                )
            )
            .varbinds[0]
            .value.value
            for _ in range(3)
        ]

        self.assertEqual((error.error_status, error.error_index), (5, 1))
        self.assertGreaterEqual(elapsed, 0.015)
        self.assertEqual(wrong.varbinds[0].value.type_name, "OCTET_STRING")
        self.assertEqual(counter_first.varbinds[0].value.value, 2**32 - 1)
        self.assertEqual(counter_second.varbinds[0].value.value, 0)
        self.assertEqual(sequence, [1, 2, 1])
        self.assertEqual(agent.stats.fixture_drops, 1)
        self.assertEqual(agent.stats.delayed_responses, 1)

    async def test_signed_policy_cidr_rate_expiry_response_limit_and_secret_boundary(self) -> None:
        port = _free_udp_port()
        valid = self._policy(port)
        tampered = replace(valid, client_cidr="192.0.2.0/24")
        with self.assertRaises(SnmpAgentPolicyError) as signature_error:
            await self._start(port=port, policy=tampered)
        self.assertEqual(signature_error.exception.code, "SNMP_AGENT_POLICY_SIGNATURE_INVALID")

        missing_port = _free_udp_port()
        with self.assertRaises(SnmpAgentPolicyError) as missing_error:
            await SnmpV1V2Agent.start(
                self.entries,
                community=self.community,
                secret_policy_id="community-policy-1",
                policy=None,  # type: ignore[arg-type]
                policy_public_key=self.signer.public_key(),
                port=missing_port,
                clock_ns=self.clock,
            )
        self.assertEqual(missing_error.exception.code, "SNMP_AGENT_LEGACY_POLICY_REQUIRED")

        cidr_port = _free_udp_port()
        cidr_denied = await self._start(
            port=cidr_port,
            policy=self._policy(cidr_port, client_cidr="192.0.2.0/24"),
        )
        with self.assertRaises(TimeoutError):
            await self._request(
                cidr_denied,
                version=SnmpVersion.V2C,
                pdu_type=SnmpPduType.GET_REQUEST,
                oids=(f"{_ROOT}.1.0",),
                timeout=0.03,
            )
        self.assertEqual(cidr_denied.stats.policy_rejections, 1)

        limited_port = _free_udp_port()
        limited = await self._start(
            port=limited_port,
            policy=self._policy(limited_port, max_rate_per_second=1),
        )
        await self._request(
            limited,
            version=SnmpVersion.V2C,
            pdu_type=SnmpPduType.GET_REQUEST,
            oids=(f"{_ROOT}.1.0",),
        )
        with self.assertRaises(TimeoutError):
            await self._request(
                limited,
                version=SnmpVersion.V2C,
                pdu_type=SnmpPduType.GET_REQUEST,
                oids=(f"{_ROOT}.1.0",),
                timeout=0.03,
            )
        self.clock.now_ns += 1_000_000_001
        await self._request(
            limited,
            version=SnmpVersion.V2C,
            pdu_type=SnmpPduType.GET_REQUEST,
            oids=(f"{_ROOT}.1.0",),
        )
        self.clock.now_ns = _NOW_NS + 10_000_000_001
        with self.assertRaises(TimeoutError):
            await self._request(
                limited,
                version=SnmpVersion.V2C,
                pdu_type=SnmpPduType.GET_REQUEST,
                oids=(f"{_ROOT}.1.0",),
                timeout=0.03,
            )

        self.assertEqual(limited.stats.rate_limited, 1)
        self.assertEqual(limited.stats.policy_rejections, 1)
        self.assertNotIn("agent-community-canary", repr(limited.evidence))
        self.assertEqual(limited.evidence.lease_id, "agent-lease-1")

        self.clock.now_ns = _NOW_NS
        size_port = _free_udp_port()
        oversized = await self._start(
            entries={f"{_ROOT}.1.0": octet_string_value(b"x" * 200)},
            port=size_port,
            policy=self._policy(size_port, max_response_bytes=64),
        )
        too_big = await self._request(
            oversized,
            version=SnmpVersion.V2C,
            pdu_type=SnmpPduType.GET_REQUEST,
            oids=(f"{_ROOT}.1.0",),
        )
        self.assertEqual(too_big.error_status, 1)
        self.assertEqual(too_big.varbinds, ())

    async def test_restart_policy_persists_or_resets_fixture_state_with_hash_evidence(self) -> None:
        entries = {f"{_ROOT}.14.0": unsigned_value("COUNTER32", 2**32 - 1)}
        fixtures = {f"{_ROOT}.14.0": SnmpOidFixture(counter_increment=1)}
        state_path = Path(self.temporary_directory.name) / "agent-state.json"

        first_port = _free_udp_port()
        first = await self._start(
            entries=entries,
            fixtures=fixtures,
            restart_state_policy="persist",
            state_path=state_path,
            port=first_port,
        )
        first_read = await self._request(
            first,
            version=SnmpVersion.V2C,
            pdu_type=SnmpPduType.GET_REQUEST,
            oids=(f"{_ROOT}.14.0",),
        )
        first_hash = first.evidence.state_sha256
        await first.close()
        self.agents.remove(first)

        second_port = _free_udp_port()
        second = await self._start(
            entries=entries,
            fixtures=fixtures,
            restart_state_policy="persist",
            state_path=state_path,
            port=second_port,
        )
        restored_read = await self._request(
            second,
            version=SnmpVersion.V2C,
            pdu_type=SnmpPduType.GET_REQUEST,
            oids=(f"{_ROOT}.14.0",),
        )

        reset_port = _free_udp_port()
        reset = await self._start(
            entries=entries,
            fixtures=fixtures,
            restart_state_policy="reset",
            state_path=state_path,
            port=reset_port,
        )
        reset_read = await self._request(
            reset,
            version=SnmpVersion.V2C,
            pdu_type=SnmpPduType.GET_REQUEST,
            oids=(f"{_ROOT}.14.0",),
        )

        self.assertEqual(first_read.varbinds[0].value.value, 2**32 - 1)
        self.assertEqual(restored_read.varbinds[0].value.value, 0)
        self.assertEqual(reset_read.varbinds[0].value.value, 2**32 - 1)
        self.assertTrue(second.evidence.restored_persisted_state)
        self.assertFalse(reset.evidence.restored_persisted_state)
        self.assertNotEqual(first_hash, second.evidence.state_sha256)
        self.assertEqual(second.evidence.restart_state_policy, "persist")

    def test_profile_binds_agent_sources_and_tests(self) -> None:
        profile = json.loads(_PROFILE_PATH.read_text(encoding="utf-8"))
        bindings = {binding["path"]: binding["sha256"] for binding in profile["source_bindings"]}

        self.assertEqual(
            profile["verifies"],
            ["FR-SNM-017", "FR-SNM-018", "FR-SNM-019", "FR-SNM-020"],
        )
        for path in (
            "src/netverify/snmp/agent.py",
            "src/netverify/snmp/agent_policy.py",
            "src/netverify/snmp/__init__.py",
            "tests/test_snmp_agent.py",
        ):
            self.assertEqual(
                bindings[path],
                hashlib.sha256((_PROJECT_ROOT / path).read_bytes()).hexdigest(),
            )


if __name__ == "__main__":
    unittest.main()
