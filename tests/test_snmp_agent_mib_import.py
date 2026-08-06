from __future__ import annotations

import hashlib
import json
import socket
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from netverify.security import SecretValue
from netverify.snmp import (
    SNMP_AGENT_MIB_IMPORT_RESULT_KEY,
    SnmpAgentMibImporter,
    SnmpAgentMibImportError,
    SnmpAgentMibValue,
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
    sign_mib_import_approval,
)

_HOST = "127.0.0.1"
_NOW_NS = 1_783_629_000_000_000_000


def _free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as candidate:
        candidate.bind((_HOST, 0))
        return int(candidate.getsockname()[1])


def _manifest(
    *,
    module: str,
    revision: str,
    source_sha256: str,
    root: str,
) -> bytes:
    return json.dumps(
        {
            "license": "BSD-2-Clause",
            "mib_source_sha256": source_sha256,
            "module": module,
            "revision": revision,
            "schema_version": "snmp-mib-manifest/v1",
            "source": "approved-local-fixture",
            "symbols": [
                {
                    "access": "read-write",
                    "indexes": [],
                    "kind": "scalar",
                    "name": "agentScalar",
                    "oid": f"{root}.1.0",
                    "syntax": "INTEGER",
                    "textual_convention": None,
                },
                {
                    "access": "read-only",
                    "indexes": [{"name": "ifIndex", "syntax": "INTEGER"}],
                    "kind": "column",
                    "name": "agentIfName",
                    "oid": f"{root}.2.1.2",
                    "syntax": "OCTET_STRING",
                    "textual_convention": "DisplayString",
                },
            ],
        },
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")


class SnmpAgentMibImportTests(unittest.IsolatedAsyncioTestCase):
    async def test_approved_import_conflict_and_live_agent_provenance(self) -> None:
        signer = Ed25519PrivateKey.generate()
        source = b"NETVERIFY-AGENT-MIB DEFINITIONS ::= BEGIN END"
        source_hash = hashlib.sha256(source).hexdigest()
        manifest = _manifest(
            module="NETVERIFY-AGENT-MIB",
            revision="2026-08-04",
            source_sha256=source_hash,
            root="1.3.6.1.4.1.55555.30",
        )
        approval = sign_mib_import_approval(
            approval_id="approval:mib-import:1",
            module="NETVERIFY-AGENT-MIB",
            revision="2026-08-04",
            manifest_sha256=hashlib.sha256(manifest).hexdigest(),
            mib_source_sha256=source_hash,
            issued_at_ns=_NOW_NS - 1,
            expires_at_ns=_NOW_NS + 10_000_000_000,
            private_key=signer,
        )
        importer = SnmpAgentMibImporter()
        result = importer.import_module(
            manifest,
            source,
            (
                SnmpAgentMibValue("agentScalar", integer_value(7)),
                SnmpAgentMibValue(
                    "agentIfName",
                    octet_string_value(b"uplink"),
                    indexes=(("ifIndex", 3),),
                ),
            ),
            approval=approval,
            approval_public_key=signer.public_key(),
            now_ns=_NOW_NS,
        )
        self.assertEqual(result.result_key, SNMP_AGENT_MIB_IMPORT_RESULT_KEY)
        self.assertEqual(result.source, "approved-local-fixture")
        self.assertEqual(result.license, "BSD-2-Clause")
        self.assertEqual(
            tuple(instance.oid for instance in result.instances),
            (
                parse_oid("1.3.6.1.4.1.55555.30.1.0"),
                parse_oid("1.3.6.1.4.1.55555.30.2.1.2.3"),
            ),
        )
        self.assertEqual(result.writable_oids, (result.instances[0].oid,))

        other_source = b"OTHER-MIB DEFINITIONS ::= BEGIN END"
        other_hash = hashlib.sha256(other_source).hexdigest()
        other_manifest = _manifest(
            module="OTHER-MIB",
            revision="2026-08-04",
            source_sha256=other_hash,
            root="1.3.6.1.4.1.55555.31",
        )
        other_approval = sign_mib_import_approval(
            approval_id="approval:mib-import:2",
            module="OTHER-MIB",
            revision="2026-08-04",
            manifest_sha256=hashlib.sha256(other_manifest).hexdigest(),
            mib_source_sha256=other_hash,
            issued_at_ns=_NOW_NS - 1,
            expires_at_ns=_NOW_NS + 10_000_000_000,
            private_key=signer,
        )
        with self.assertRaises(SnmpAgentMibImportError) as conflict:
            importer.import_module(
                other_manifest,
                other_source,
                (SnmpAgentMibValue("agentScalar", integer_value(9)),),
                approval=other_approval,
                approval_public_key=signer.public_key(),
                now_ns=_NOW_NS,
            )
        self.assertEqual(conflict.exception.code, "SNMP_MIB_IMPORT_SYMBOL_CONFLICT")
        self.assertEqual(len(importer.registry.modules), 1)

        port = _free_udp_port()
        listener_policy = sign_agent_legacy_policy(
            policy_id="agent-policy:mib-import",
            listener_host=_HOST,
            listener_port=port,
            client_cidr="127.0.0.1/32",
            allowed_versions=("v2c",),
            secret_policy_id="community-policy:mib-import",
            max_rate_per_second=100,
            max_response_bytes=65_507,
            lease_id="lease:mib-import",
            issued_at_ns=_NOW_NS - 1,
            expires_at_ns=_NOW_NS + 10_000_000_000,
            private_key=signer,
        )
        community = SecretValue("mib-import-community")
        agent = await SnmpV1V2Agent.start(
            result.agent_entries(),
            community=community,
            secret_policy_id="community-policy:mib-import",
            policy=listener_policy,
            policy_public_key=signer.public_key(),
            writable_oids=result.writable_oids,
            mib_import=result,
            port=port,
            clock_ns=lambda: _NOW_NS,
        )
        try:
            request = encode_message(
                version=SnmpVersion.V2C,
                community=community.reveal_bytes(),
                pdu_type=SnmpPduType.GET_REQUEST,
                request_id=41,
                varbinds=tuple(SnmpVarBind(oid, null_value()) for oid in result.agent_entries()),
            )
            response = decode_message(
                await UdpSnmpTransport().request(
                    request,
                    SnmpTarget(
                        _HOST,
                        port,
                        SnmpVersion.V2C,
                        community.reveal_bytes(),
                    ),
                )
            )
            self.assertEqual(
                tuple(varbind.value.display for varbind in response.varbinds),
                ("7", "uplink"),
            )
            set_scalar = encode_message(
                version=SnmpVersion.V2C,
                community=community.reveal_bytes(),
                pdu_type=SnmpPduType.SET_REQUEST,
                request_id=42,
                varbinds=(SnmpVarBind(result.instances[0].oid, integer_value(8)),),
            )
            set_response = decode_message(
                await UdpSnmpTransport().request(
                    set_scalar,
                    SnmpTarget(
                        _HOST,
                        port,
                        SnmpVersion.V2C,
                        community.reveal_bytes(),
                    ),
                )
            )
            self.assertEqual(set_response.error_status, 0)

            set_read_only = encode_message(
                version=SnmpVersion.V2C,
                community=community.reveal_bytes(),
                pdu_type=SnmpPduType.SET_REQUEST,
                request_id=43,
                varbinds=(
                    SnmpVarBind(
                        result.instances[1].oid,
                        octet_string_value(b"changed"),
                    ),
                ),
            )
            read_only_response = decode_message(
                await UdpSnmpTransport().request(
                    set_read_only,
                    SnmpTarget(
                        _HOST,
                        port,
                        SnmpVersion.V2C,
                        community.reveal_bytes(),
                    ),
                )
            )
            self.assertEqual(read_only_response.error_status, 17)
            self.assertEqual(agent.evidence.mib_module, "NETVERIFY-AGENT-MIB")
            self.assertEqual(agent.evidence.mib_license, "BSD-2-Clause")
            self.assertEqual(agent.evidence.mib_import_sha256, result.import_sha256)
        finally:
            await agent.close()
            community.clear()


if __name__ == "__main__":
    unittest.main()
