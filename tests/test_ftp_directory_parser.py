from __future__ import annotations

import unittest

from netverify.workbench.file_transfer_service import _ftp_directory_json


class FtpDirectoryParserTests(unittest.TestCase):
    def test_nokia_sros_listing_has_clean_names_and_skips_volume_text(self) -> None:
        directory = _ftp_directory_json(
            "\r\n".join(
                (
                    "11/30/2025 09:24a             2514 config.ndx.9",
                    "11/30/2025 09:24a             6586 000.pcap",
                    "12/09/2025 10:27a    <DIR>         EHS-LOG/",
                    "12/09/2025 10:53a              705 bof.cfg.5",
                    "12/26/2025 04:36a           153956 config0831_test.cfg",
                    "Directory of cf3:\\",
                    "Volume in drive cf3 on slot A is formatted as FAT32",
                    "Volume in drive cf3 on slot A is SWISSMEMORY.",
                )
            ),
            "/",
        )

        self.assertEqual(directory["entry_count"], 5)
        entries = directory["entries"]
        self.assertEqual(entries[0]["name"], "EHS-LOG")
        self.assertTrue(entries[0]["is_directory"])
        selected = next(item for item in entries if item["name"] == "config0831_test.cfg")
        self.assertEqual(selected["path"], "/config0831_test.cfg")
        self.assertEqual(selected["size"], 153956)
        self.assertEqual(selected["modified_at"], "12/26/2025 04:36A")

    def test_windows_dos_listing_remains_supported(self) -> None:
        directory = _ftp_directory_json(
            "08-31-2026  03:17PM       2048 backup.cfg\r\n",
            "/config",
        )
        self.assertEqual(directory["entries"][0]["name"], "backup.cfg")
        self.assertEqual(directory["entries"][0]["path"], "/config/backup.cfg")


if __name__ == "__main__":
    unittest.main()
