from __future__ import annotations

import asyncio
import tempfile
import threading
import unittest
from pathlib import Path

import asyncssh
from PySide6.QtCore import QMimeData, QPointF, Qt, QUrl
from PySide6.QtGui import QDropEvent
from PySide6.QtWidgets import QApplication, QTreeWidgetItem

from netverify.ui.workbench_window import (
    _SFTP_DIRECTORY_ROLE,
    _SFTP_REMOTE_PATH_ROLE,
    _SftpBrowserTree,
)
from netverify.workbench import WorkbenchRuntime, WorkbenchRuntimeConfig


class _PasswordSshServer(asyncssh.SSHServer):
    def begin_auth(self, username: str) -> bool:
        return True

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        return username == "operator" and password == "sftp-test-secret"


class _SftpTestServer:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.key = asyncssh.generate_private_key("ssh-ed25519")
        self.fingerprint = self.key.get_fingerprint("sha256")
        self.port = 0
        self._loop = asyncio.new_event_loop()
        self._acceptor: asyncssh.SSHAcceptor | None = None
        self._ready = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> None:
        self._thread.start()
        if not self._ready.wait(timeout=10):
            raise RuntimeError("SFTP test server did not start")

    def close(self) -> None:
        if self._acceptor is not None:
            self._loop.call_soon_threadsafe(self._acceptor.close)
            close_future = asyncio.run_coroutine_threadsafe(
                self._acceptor.wait_closed(), self._loop
            )
            close_future.result(timeout=10)
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(timeout=10)
        self._loop.close()

    def _run(self) -> None:
        asyncio.set_event_loop(self._loop)
        self._acceptor = self._loop.run_until_complete(
            asyncssh.create_server(
                _PasswordSshServer,
                "127.0.0.1",
                0,
                server_host_keys=[self.key],
                sftp_factory=lambda channel: asyncssh.SFTPServer(
                    channel, chroot=str(self.root).encode()
                ),
            )
        )
        self.port = self._acceptor.get_addresses()[0][1]
        self._ready.set()
        self._loop.run_forever()


class WorkbenchSftpTests(unittest.TestCase):
    def test_file_drop_uses_the_folder_row_as_upload_destination(self) -> None:
        application = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "router.cfg"
            source.write_text("configure\n", encoding="utf-8")
            tree = _SftpBrowserTree()
            tree.setHeaderLabels(["Name"])
            tree.set_current_remote_path("/home/admin")
            folder = QTreeWidgetItem(["config"])
            folder.setData(0, _SFTP_REMOTE_PATH_ROLE, "/home/admin/config")
            folder.setData(0, _SFTP_DIRECTORY_ROLE, True)
            tree.addTopLevelItem(folder)
            tree.resize(480, 240)
            tree.show()
            application.processEvents()

            mime = QMimeData()
            mime.setUrls([QUrl.fromLocalFile(str(source))])
            dropped: list[tuple[tuple[str, ...], str]] = []
            tree.filesDropped.connect(
                lambda paths, remote: dropped.append((tuple(paths), remote))
            )
            event = QDropEvent(
                QPointF(tree.visualItemRect(folder).center()),
                Qt.DropAction.CopyAction,
                mime,
                Qt.MouseButton.LeftButton,
                Qt.KeyboardModifier.NoModifier,
            )
            tree.dropEvent(event)

            self.assertTrue(event.isAccepted())
            self.assertEqual(len(dropped), 1)
            self.assertEqual(Path(dropped[0][0][0]).resolve(), source.resolve())
            self.assertEqual(dropped[0][1], "/home/admin/config")
            tree.close()

    def test_sftp_explorer_round_trip_uses_registered_ssh_target(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            remote_root = root / "remote"
            (remote_root / "config").mkdir(parents=True)
            (remote_root / "config" / "existing.cfg").write_text(
                "system { name test; }\n", encoding="utf-8"
            )
            server = _SftpTestServer(remote_root)
            server.start()
            runtime = WorkbenchRuntime(
                WorkbenchRuntimeConfig(
                    root / "runtime",
                    Path(__file__).parents[1]
                    / "docs"
                    / "requirements"
                    / "build-capability-manifest.json",
                )
            )
            try:
                client = runtime.client()
                project = client.request(
                    "POST",
                    "/v1/projects",
                    payload={
                        "name": "SFTP Lab",
                        "owner": "local",
                        "timezone": "Asia/Seoul",
                    },
                    mutation=True,
                ).body["project"]
                credential = client.request(
                    "POST",
                    "/v1/credentials",
                    payload={
                        "kind": "CLI_PASSWORD",
                        "label": "sftp-login",
                        "username": "operator",
                        "password": "sftp-test-secret",
                    },
                    mutation=True,
                ).body["credential"]
                device = client.request(
                    "POST",
                    f"/v1/projects/{project['id']}/devices",
                    payload={"name": "mock-sftp", "mgmt_host": "127.0.0.1"},
                    mutation=True,
                ).body["device"]
                endpoint = client.request(
                    "POST",
                    f"/v1/devices/{device['id']}/endpoints",
                    payload={
                        "protocol": "ssh",
                        "role": "management",
                        "host": "127.0.0.1",
                        "port": server.port,
                        "transport": "ssh",
                        "address_family": "ipv4",
                        "timeout_ms": 5000,
                        "trust_policy": {
                            "mode": "pinned-sha256",
                            "pinned_sha256": server.fingerprint,
                            "prompt_pattern": "[>#] ?$",
                            "encoding": "utf-8",
                        },
                        "credential_ref_id": credential["credential_id"],
                    },
                    mutation=True,
                ).body["endpoint"]

                targets = client.request(
                    "GET", f"/v1/file-transfer/sftp/targets?project_id={project['id']}"
                )
                connected = client.request(
                    "POST",
                    "/v1/file-transfer/sftp/connect",
                    payload={"project_id": project["id"], "endpoint_id": endpoint["id"]},
                    mutation=True,
                )
                self.assertEqual(targets.status, 200)
                self.assertEqual(targets.body["items"][0]["device_name"], "mock-sftp")
                self.assertEqual(connected.status, 201)
                session_id = connected.body["connection"]["session"]["session_id"]

                config = client.request(
                    "GET",
                    f"/v1/file-transfer/sftp/sessions/{session_id}/entries?path=/config",
                )
                self.assertEqual(config.body["directory"]["entries"][0]["name"], "existing.cfg")

                upload_source = root / "upload.txt"
                upload_source.write_text("uploaded over real SFTP\n", encoding="utf-8")
                uploaded = client.request(
                    "POST",
                    f"/v1/file-transfer/sftp/sessions/{session_id}/upload",
                    payload={
                        "local_paths": [str(upload_source)],
                        "remote_directory": "/config",
                        "allow_overwrite": False,
                    },
                    mutation=True,
                )
                self.assertEqual(uploaded.body["receipt"]["status"], "PASSED")
                self.assertEqual(
                    (remote_root / "config" / "upload.txt").read_text(encoding="utf-8"),
                    "uploaded over real SFTP\n",
                )

                created = client.request(
                    "POST",
                    f"/v1/file-transfer/sftp/sessions/{session_id}/directories",
                    payload={"parent_path": "/config", "name": "archive"},
                    mutation=True,
                )
                self.assertEqual(created.body["receipt"]["status"], "PASSED")
                self.assertTrue((remote_root / "config" / "archive").is_dir())

                destination = root / "downloaded.txt"
                downloaded = client.request(
                    "POST",
                    f"/v1/file-transfer/sftp/sessions/{session_id}/download",
                    payload={
                        "remote_path": "/config/upload.txt",
                        "local_path": str(destination),
                        "allow_overwrite": False,
                    },
                    mutation=True,
                )
                self.assertEqual(downloaded.body["receipt"]["status"], "PASSED")
                self.assertEqual(
                    destination.read_text(encoding="utf-8"),
                    "uploaded over real SFTP\n",
                )

                disconnected = client.request(
                    "POST",
                    f"/v1/file-transfer/sftp/sessions/{session_id}/disconnect",
                    payload={},
                    mutation=True,
                )
                self.assertEqual(disconnected.body["session"]["state"], "DISCONNECTED")
            finally:
                runtime.close()
                server.close()


if __name__ == "__main__":
    unittest.main()
