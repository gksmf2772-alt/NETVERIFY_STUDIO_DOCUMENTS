from __future__ import annotations

import asyncio
import secrets
import tempfile
import unittest
from pathlib import Path

import asyncssh

from netverify.workbench import WorkbenchRuntime, WorkbenchRuntimeConfig
from tests.test_cli_ssh_jump import _HOST, _Server, _State


class WorkbenchCliJumpTests(unittest.IsolatedAsyncioTestCase):
    async def test_gui_api_executes_only_the_approved_one_hop_route(self) -> None:
        target_password = secrets.token_urlsafe(24)
        jump_password = secrets.token_urlsafe(24)
        target_key = asyncssh.generate_private_key("ssh-ed25519")
        target_state = _State("target-user", target_password)
        target_server = await self._start_server(target_state, target_key)
        self.addAsyncCleanup(self._close_server, target_server)

        jump_key = asyncssh.generate_private_key("ssh-ed25519")
        jump_state = _State(
            "jump-user",
            jump_password,
            forward_target=(_HOST, target_server.get_port()),
        )
        jump_server = await self._start_server(jump_state, jump_key)
        self.addAsyncCleanup(self._close_server, jump_server)

        with tempfile.TemporaryDirectory() as directory:
            runtime = WorkbenchRuntime(
                WorkbenchRuntimeConfig(
                    Path(directory),
                    Path(__file__).parents[1]
                    / "docs"
                    / "requirements"
                    / "build-capability-manifest.json",
                )
            )
            try:
                receipt, evidence = await asyncio.to_thread(
                    self._run_workbench_flow,
                    runtime,
                    jump_password,
                    target_password,
                    jump_server.get_port(),
                    target_server.get_port(),
                    jump_key.get_fingerprint("sha256"),
                    target_key.get_fingerprint("sha256"),
                )
            finally:
                runtime.close()

        self.assertEqual(receipt["status"], "PASSED")
        self.assertEqual(receipt["normalized_output"], "via-approved-jump")
        self.assertEqual(jump_state.forwarding_requests, [(_HOST, target_server.get_port())])
        self.assertEqual(target_state.exec_commands, ["show route"])
        jump_evidence = receipt["protocol_evidence"]["jump_evidence"]
        self.assertEqual(jump_evidence["route_kind"], "one-hop")
        self.assertFalse(jump_evidence["direct_fallback_allowed"])
        self.assertEqual(evidence["transcript"]["jump_event_count"], 0)
        self.assertNotIn(target_password, str(receipt))
        self.assertNotIn(jump_password, str(receipt))

    @staticmethod
    def _run_workbench_flow(
        runtime: WorkbenchRuntime,
        jump_password: str,
        target_password: str,
        jump_port: int,
        target_port: int,
        jump_fingerprint: str,
        target_fingerprint: str,
    ) -> tuple[dict[str, object], dict[str, object]]:
        client = runtime.client()
        project = client.request(
            "POST",
            "/v1/projects",
            payload={"name": "SSH Jump GUI Lab", "owner": "local", "timezone": "Asia/Seoul"},
            mutation=True,
        ).body["project"]

        def endpoint(name: str, username: str, password: str, port: int, fingerprint: str):
            credential = client.request(
                "POST",
                "/v1/credentials",
                payload={
                    "kind": "CLI_PASSWORD",
                    "label": name,
                    "username": username,
                    "password": password,
                },
                mutation=True,
            ).body["credential"]
            device = client.request(
                "POST",
                f"/v1/projects/{project['id']}/devices",
                payload={"name": name, "mgmt_host": _HOST},
                mutation=True,
            ).body["device"]
            return client.request(
                "POST",
                f"/v1/devices/{device['id']}/endpoints",
                payload={
                    "protocol": "ssh",
                    "role": "management",
                    "host": _HOST,
                    "port": port,
                    "transport": "ssh",
                    "address_family": "auto",
                    "timeout_ms": 5000,
                    "trust_policy": {
                        "mode": "pinned-sha256",
                        "pinned_sha256": fingerprint,
                        "prompt_pattern": "router> ?$",
                        "encoding": "utf-8",
                    },
                    "credential_ref_id": credential["credential_id"],
                },
                mutation=True,
            ).body["endpoint"]

        jump = endpoint("Jump Router", "jump-user", jump_password, jump_port, jump_fingerprint)
        target = endpoint(
            "Target Router", "target-user", target_password, target_port, target_fingerprint
        )
        preflight = client.request(
            "POST",
            "/v1/cli/jump-preflight",
            payload={
                "target_endpoint_id": target["id"],
                "jump_endpoint_id": jump["id"],
            },
            mutation=True,
        ).body["preflight"]
        receipt = client.request(
            "POST",
            "/v1/cli/execute",
            payload={
                "endpoint_id": target["id"],
                "command": "show route",
                "channel_mode": "exec",
                "telnet_lab_opt_in": False,
                "jump_endpoint_id": jump["id"],
                "jump_approval_id": preflight["approval_id"],
                "jump_approved_at_ns": preflight["approved_at_ns"],
                "jump_expires_at_ns": preflight["expires_at_ns"],
                "jump_approval_confirmed": True,
            },
            mutation=True,
        ).body["receipt"]
        evidence = client.request(
            "GET", f"/v1/cli/receipts/{receipt['receipt_id']}/evidence"
        ).body["evidence"]
        return receipt, evidence

    @staticmethod
    async def _start_server(state: _State, host_key: asyncssh.SSHKey) -> asyncssh.SSHAcceptor:
        return await asyncssh.create_server(
            lambda: _Server(state),
            _HOST,
            0,
            config=None,
            server_host_keys=[host_key],
            kex_algs=("curve25519-sha256",),
            encryption_algs=("aes256-gcm@openssh.com",),
            mac_algs=("hmac-sha2-256",),
            compression_algs=("none",),
            encoding=None,
            login_timeout=5,
        )

    @staticmethod
    async def _close_server(server: asyncssh.SSHAcceptor) -> None:
        server.close()
        await server.wait_closed()


if __name__ == "__main__":
    unittest.main()
