from __future__ import annotations

import asyncio
import hashlib
import unittest

from netverify.file_transfer import (
    FtpClient,
    FtpClientConfig,
    FtpClientError,
    FtpCredentials,
    FtpDataMode,
    FtpHashStatus,
)
from netverify.security import SecretValue


class _ScriptedFtpServer:
    def __init__(self) -> None:
        self.files: dict[str, bytes] = {"seed.bin": b"abcdefghij"}
        self.server: asyncio.AbstractServer | None = None
        self.fail_next_stor = False
        self.pasv_advertised = "127.0.0.1"
        self.active_advertisements: list[str] = []

    async def start(self) -> tuple[str, int]:
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        host, port = self.server.sockets[0].getsockname()[:2]
        return str(host), int(port)

    async def close(self) -> None:
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        passive_server: asyncio.AbstractServer | None = None
        passive_stream: asyncio.Future[tuple[asyncio.StreamReader, asyncio.StreamWriter]] | None = (
            None
        )
        active_endpoint: tuple[str, int] | None = None
        rest_offset = 0
        rename_source: str | None = None

        async def reply(line: str) -> None:
            writer.write(line.encode("latin-1") + b"\r\n")
            await writer.drain()

        async def open_passive() -> tuple[
            int, asyncio.Future[tuple[asyncio.StreamReader, asyncio.StreamWriter]]
        ]:
            nonlocal passive_server
            loop = asyncio.get_running_loop()
            accepted: asyncio.Future[tuple[asyncio.StreamReader, asyncio.StreamWriter]] = (
                loop.create_future()
            )

            def accept(
                data_reader: asyncio.StreamReader, data_writer: asyncio.StreamWriter
            ) -> None:
                if not accepted.done():
                    accepted.set_result((data_reader, data_writer))
                else:
                    data_writer.close()

            passive_server = await asyncio.start_server(accept, "127.0.0.1", 0)
            port = int(passive_server.sockets[0].getsockname()[1])
            return port, accepted

        async def data_stream() -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
            if passive_stream is not None:
                return await asyncio.wait_for(passive_stream, timeout=2)
            if active_endpoint is None:
                raise AssertionError("transfer command without data endpoint")
            return await asyncio.open_connection(*active_endpoint)

        async def finish_data(data_writer: asyncio.StreamWriter) -> None:
            nonlocal passive_server, passive_stream
            data_writer.close()
            await data_writer.wait_closed()
            if passive_server is not None:
                passive_server.close()
                await passive_server.wait_closed()
            passive_server = None
            passive_stream = None

        await reply("220-NetVerify scripted FTP")
        await reply("arbitrary continuation line")
        await reply("220 ready")
        try:
            while line := await reader.readline():
                command_line = line.rstrip(b"\r\n").decode("utf-8")
                verb, _, argument = command_line.partition(" ")
                verb = verb.upper()
                if verb == "USER":
                    await reply("331 password required")
                elif verb == "PASS":
                    await reply("230 logged in")
                elif verb == "TYPE":
                    await reply("200 type set")
                elif verb == "EPSV":
                    port, passive_stream = await open_passive()
                    await reply(f"229 entering extended passive mode (|||{port}|)")
                elif verb == "PASV":
                    port, passive_stream = await open_passive()
                    octets = self.pasv_advertised.split(".")
                    await reply(
                        "227 entering passive mode ("
                        + ",".join((*octets, str(port // 256), str(port % 256)))
                        + ")"
                    )
                elif verb == "PORT":
                    parts = argument.split(",")
                    address = ".".join(parts[:4])
                    port = int(parts[4]) * 256 + int(parts[5])
                    control_peer = str(writer.get_extra_info("peername")[0])
                    if address != control_peer:
                        await reply("500 active address mismatch")
                        continue
                    self.active_advertisements.append(address)
                    active_endpoint = (address, port)
                    await reply("200 active endpoint accepted")
                elif verb == "EPRT":
                    _, family, address, port_text, _ = argument.split("|")
                    if family != "2" or address != str(writer.get_extra_info("peername")[0]):
                        await reply("500 active address mismatch")
                        continue
                    self.active_advertisements.append(address)
                    active_endpoint = (address, int(port_text))
                    await reply("200 active endpoint accepted")
                elif verb == "REST":
                    rest_offset = int(argument)
                    await reply("350 restart marker accepted")
                elif verb == "LIST":
                    await reply("150 opening list data")
                    _data_reader, data_writer = await data_stream()
                    listing = "".join(
                        f"-rw-r--r-- 1 owner group {len(value)} Jan 01 00:00 {name}\r\n"
                        for name, value in sorted(self.files.items())
                    )
                    data_writer.write(listing.encode("ascii"))
                    await data_writer.drain()
                    await finish_data(data_writer)
                    await reply("226 list complete")
                elif verb == "RETR":
                    if argument not in self.files:
                        await reply("550 file unavailable")
                        continue
                    await reply("150 opening download data")
                    _data_reader, data_writer = await data_stream()
                    data_writer.write(self.files[argument][rest_offset:])
                    await data_writer.drain()
                    rest_offset = 0
                    await finish_data(data_writer)
                    await reply("226 download complete")
                elif verb == "STOR":
                    await reply("150 opening upload data")
                    data_reader, data_writer = await data_stream()
                    body = await data_reader.read()
                    await finish_data(data_writer)
                    self.files[argument] = body
                    if self.fail_next_stor:
                        self.fail_next_stor = False
                        await reply("426 injected partial upload")
                    else:
                        await reply("226 upload complete")
                elif verb == "RNFR":
                    if argument not in self.files:
                        await reply("550 file unavailable")
                    else:
                        rename_source = argument
                        await reply("350 rename destination required")
                elif verb == "RNTO":
                    if rename_source is None:
                        await reply("503 bad command sequence")
                    else:
                        self.files[argument] = self.files.pop(rename_source)
                        rename_source = None
                        await reply("250 rename complete")
                elif verb == "DELE":
                    if argument not in self.files:
                        await reply("550 file unavailable")
                    else:
                        del self.files[argument]
                        await reply("250 delete complete")
                elif verb == "QUIT":
                    await reply("221 goodbye")
                    break
                else:
                    await reply("502 command not implemented")
        finally:
            if passive_server is not None:
                passive_server.close()
                await passive_server.wait_closed()
            writer.close()
            await writer.wait_closed()


class FtpClientTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.fixture = _ScriptedFtpServer()
        self.host, self.port = await self.fixture.start()

    async def asyncTearDown(self) -> None:
        await self.fixture.close()

    async def test_complete_passive_active_resume_publish_and_safety_flow(self) -> None:
        credentials = FtpCredentials("operator", SecretValue("do-not-log"))
        config = FtpClientConfig(host=self.host, port=self.port, data_timeout=2, reply_timeout=2)
        async with await FtpClient.connect(config, credentials) as client:
            listing = await client.list()
            self.assertIn(b"seed.bin", listing.data)

            resumed = await client.download_bytes(
                "seed.bin", rest_offset=4, data_mode=FtpDataMode.ACTIVE
            )
            self.assertEqual(resumed.data, b"efghij")
            self.assertEqual(resumed.ledger.rest_offset, 4)
            self.assertEqual(self.fixture.active_advertisements, [client.control_local_address])

            payload = b"verified FTP payload\x00\xff"
            uploaded = await client.upload_bytes(payload, "published.bin")
            self.assertEqual(self.fixture.files["published.bin"], payload)
            self.assertEqual(uploaded.hash_status, FtpHashStatus.REMOTE_REDOWNLOAD_VERIFIED)
            self.assertEqual(uploaded.local_sha256, hashlib.sha256(payload).hexdigest())
            self.assertEqual(uploaded.local_sha256, uploaded.remote_redownload_sha256)
            self.assertEqual(len(uploaded.result_key), 64)
            self.assertNotIn("do-not-log", repr(uploaded))

            await client.rename("published.bin", "renamed.bin")
            await client.delete("renamed.bin")
            self.assertNotIn("renamed.bin", self.fixture.files)

            self.fixture.fail_next_stor = True
            with self.assertRaises(FtpClientError) as failure:
                await client.upload_bytes(b"partial", "must-not-exist.bin")
            self.assertTrue(failure.exception.ledger.partial)
            self.assertTrue(failure.exception.ledger.cleanup_succeeded)
            self.assertNotIn("must-not-exist.bin", self.fixture.files)
            self.assertFalse(any(name.endswith(".part") for name in self.fixture.files))

        self.fixture.pasv_advertised = "127.0.0.2"
        strict_pasv = FtpClientConfig(
            host=self.host,
            port=self.port,
            prefer_epsv=False,
            data_timeout=2,
            reply_timeout=2,
        )
        async with await FtpClient.connect(strict_pasv, credentials) as client:
            with self.assertRaisesRegex(FtpClientError, "ftp_pasv_address"):
                await client.list()


if __name__ == "__main__":
    unittest.main()
