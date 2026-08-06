from __future__ import annotations

import ftplib
import io
import socket
import tempfile
import time
import unittest
from pathlib import Path

from netverify.file_transfer import (
    FtpLegacyCleartextPolicy,
    FtpPasswordRecord,
    FtpPermission,
    FtpServer,
    FtpServerConfig,
    FtpServerUser,
)
from netverify.security import SecretValue


class FtpServerTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "root"
        self.root.mkdir()
        (self.root / "seed.bin").write_bytes(b"abcdefghij")
        password = SecretValue("server-test-secret")
        user = FtpServerUser(
            user_reference="fixture-user-01",
            username="operator",
            password=FtpPasswordRecord.from_secret(password, salt=b"0123456789abcdef"),
            root=self.root,
            permissions=frozenset(FtpPermission),
            quota_bytes=128,
            max_file_bytes=64,
            passive_port_min=50300,
            passive_port_max=50301,
            allow_overwrite=True,
        )
        password.clear()
        self.server = FtpServer(
            FtpServerConfig(
                host="127.0.0.1",
                port=0,
                users=(user,),
                cleartext_policy=FtpLegacyCleartextPolicy(
                    enabled=True,
                    expires_unix=int(time.time()) + 120,
                    approval_id="test-only-cleartext",
                    reason="localhost FTP server capability test",
                ),
                passive_port_min=50300,
                passive_port_max=50301,
                allow_active=True,
                idle_timeout=3,
                data_timeout=3,
            )
        )
        self.host, self.port = await self.server.start()

    async def asyncTearDown(self) -> None:
        await self.server.close()
        self.temp.cleanup()

    async def test_independent_client_control_transfer_path_quota_and_cleanup(self) -> None:
        result = await self._run_blocking_client_flow()
        self.assertEqual(result["download"], b"abcdefghij")
        self.assertEqual(result["resume"], b"efghij")
        self.assertEqual(result["active"], b"abcdefghij")
        self.assertEqual(result["ascii_lines"], ["first", "second"])
        self.assertEqual(result["pre_auth_code"], 530)
        self.assertEqual(result["bounce_code"], 501)
        self.assertTrue(result["pool_exhausted"])
        self.assertFalse((self.root / "oversize.bin").exists())
        self.assertFalse((self.root / "escape.bin").exists())
        self.assertFalse(any(path.name.endswith(".part") for path in self.root.iterdir()))
        self.assertFalse(self.server._leased_passive_ports)

        commands = {ledger.command for ledger in self.server.transfer_ledgers}
        self.assertTrue({"LIST", "NLST", "RETR", "STOR"}.issubset(commands))
        completed_store = next(
            ledger
            for ledger in self.server.transfer_ledgers
            if ledger.command == "STOR" and ledger.result == "complete"
        )
        self.assertEqual(completed_store.authenticated_user_reference, "fixture-user-01")
        self.assertTrue(completed_store.cleanup_succeeded)
        self.assertEqual(len(completed_store.result_key), 64)
        evidence = repr(
            (self.server.audit_events, self.server.control_events, self.server.transfer_ledgers)
        )
        self.assertNotIn("server-test-secret", evidence)

    async def _run_blocking_client_flow(self) -> dict[str, object]:
        import asyncio

        return await asyncio.to_thread(self._blocking_client_flow)

    def _blocking_client_flow(self) -> dict[str, object]:
        pre_auth_code = self._raw_pre_auth_rejection()
        bounce_code = self._raw_active_bounce_rejection()

        ftp = ftplib.FTP()
        ftp.connect(self.host, self.port, timeout=3)
        ftp.login("operator", "server-test-secret")
        ftp.sendcmd("FEAT")
        listing: list[str] = []
        ftp.retrlines("LIST", listing.append)
        self.assertIn("seed.bin", ftp.nlst())

        payload = b"published image bytes"
        ftp.storbinary("STOR published.bin", io.BytesIO(payload))
        downloaded = bytearray()
        ftp.retrbinary("RETR seed.bin", downloaded.extend)
        resumed = bytearray()
        ftp.retrbinary("RETR seed.bin", resumed.extend, rest=4)

        ftp.set_pasv(False)
        active = bytearray()
        ftp.retrbinary("RETR seed.bin", active.extend)
        ftp.set_pasv(True)

        ftp.storlines("STOR text.txt", io.BytesIO(b"first\nsecond\n"))
        ascii_lines: list[str] = []
        ftp.retrlines("RETR text.txt", ascii_lines.append)
        ftp.rename("published.bin", "renamed.bin")
        ftp.delete("renamed.bin")

        with self.assertRaises(ftplib.error_perm):
            ftp.storbinary("STOR oversize.bin", io.BytesIO(b"x" * 80))
        with self.assertRaises(ftplib.error_perm):
            ftp.retrbinary("RETR ../escape.bin", lambda _chunk: None)
        with self.assertRaises(ftplib.error_perm):
            ftp.storbinary("STOR forbidden:ads", io.BytesIO(b"x"))

        holder = ftplib.FTP()
        holder.connect(self.host, self.port, timeout=3)
        holder.login("operator", "server-test-secret")
        holder.sendcmd("EPSV")
        contender = ftplib.FTP()
        contender.connect(self.host, self.port, timeout=3)
        contender.login("operator", "server-test-secret")
        contender.sendcmd("EPSV")
        third = ftplib.FTP()
        third.connect(self.host, self.port, timeout=3)
        third.login("operator", "server-test-secret")
        pool_exhausted = False
        try:
            third.sendcmd("EPSV")
        except ftplib.error_temp as exc:
            pool_exhausted = str(exc).startswith("421")
        holder.quit()
        contender.quit()
        third.quit()
        ftp.quit()
        return {
            "download": bytes(downloaded),
            "resume": bytes(resumed),
            "active": bytes(active),
            "ascii_lines": ascii_lines,
            "pre_auth_code": pre_auth_code,
            "bounce_code": bounce_code,
            "pool_exhausted": pool_exhausted,
        }

    def _raw_pre_auth_rejection(self) -> int:
        with socket.create_connection((self.host, self.port), timeout=3) as connection:
            stream = connection.makefile("rwb", buffering=0)
            stream.readline()
            stream.write(b"RETR seed.bin\r\n")
            return int(stream.readline()[:3])

    def _raw_active_bounce_rejection(self) -> int:
        with socket.create_connection((self.host, self.port), timeout=3) as connection:
            stream = connection.makefile("rwb", buffering=0)
            stream.readline()
            stream.write(b"USER operator\r\n")
            stream.readline()
            stream.write(b"PASS server-test-secret\r\n")
            stream.readline()
            stream.write(b"PORT 127,0,0,2,200,200\r\n")
            return int(stream.readline()[:3])


if __name__ == "__main__":
    unittest.main()
