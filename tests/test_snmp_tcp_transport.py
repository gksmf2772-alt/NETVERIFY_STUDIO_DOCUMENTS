from __future__ import annotations

import asyncio
import unittest

from netverify.snmp import (
    SnmpManager,
    SnmpManagerError,
    SnmpPduType,
    SnmpTarget,
    SnmpVarBind,
    SnmpVersion,
    TcpSnmpTransport,
    decode_message,
    encode_message,
    octet_string_value,
)

_HOST = "127.0.0.1"


async def _read_ber_message(reader: asyncio.StreamReader) -> bytes:
    prefix = await reader.readexactly(2)
    if prefix[1] < 0x80:
        length_bytes = b""
        content_length = prefix[1]
    else:
        length_count = prefix[1] & 0x7F
        length_bytes = await reader.readexactly(length_count)
        content_length = int.from_bytes(length_bytes, "big")
    return prefix + length_bytes + await reader.readexactly(content_length)


class SnmpTcpTransportTests(unittest.IsolatedAsyncioTestCase):
    async def test_fragmented_ber_response_and_truncated_peer(self) -> None:
        requests = []

        async def handle(
            reader: asyncio.StreamReader,
            writer: asyncio.StreamWriter,
        ) -> None:
            request = decode_message(await _read_ber_message(reader))
            requests.append(request)
            if len(requests) == 1:
                response = encode_message(
                    version=request.version,
                    community=request.community,
                    pdu_type=SnmpPduType.RESPONSE,
                    request_id=request.request_id,
                    error_status=0,
                    error_index=0,
                    varbinds=(
                        SnmpVarBind(
                            request.varbinds[0].oid,
                            octet_string_value(b"x" * 200),
                        ),
                    ),
                )
                for part in (response[:1], response[1:3], response[3:17], response[17:]):
                    writer.write(part)
                    await writer.drain()
                    await asyncio.sleep(0)
            else:
                writer.write(b"\x30\x05\x02")
                await writer.drain()
            writer.close()
            await writer.wait_closed()

        server = await asyncio.start_server(handle, _HOST, 0)
        self.addAsyncCleanup(server.wait_closed)
        self.addCleanup(server.close)
        port = server.sockets[0].getsockname()[1]
        transport = TcpSnmpTransport()
        target = SnmpTarget(
            host=_HOST,
            port=port,
            version=SnmpVersion.V2C,
            community=b"tcp-lab",
        )
        manager = SnmpManager(target, transport)

        exchange = await manager.get(("1.3.6.1.2.1.1.1.0",))
        self.assertEqual(exchange.response.varbinds[0].value.raw, b"x" * 200)
        self.assertEqual(transport.transport_name, "tcp")
        self.assertEqual(requests[0].pdu_type, SnmpPduType.GET_REQUEST)

        with self.assertRaises(SnmpManagerError) as truncated:
            await manager.get(("1.3.6.1.2.1.1.1.0",))
        self.assertEqual(truncated.exception.code, "SNMP_TCP_RESPONSE_TRUNCATED")

        with self.assertRaises(SnmpManagerError) as indefinite:
            await transport.request(b"\x30\x80\x00\x00", target)
        self.assertEqual(indefinite.exception.code, "SNMP_TCP_FRAMING_INVALID")


if __name__ == "__main__":
    unittest.main()
