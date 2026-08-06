from __future__ import annotations

import asyncio
import hashlib
import json
import unittest
from dataclasses import replace
from pathlib import Path

from netverify.netconf import (
    NETCONF_EOM,
    NETCONF_NOTIFICATION_1_0,
    NETCONF_READ_OPERATIONS,
    NETCONF_SSH_PORT,
    NETCONF_SSH_SUBSYSTEM,
    NETCONF_XML_NAMESPACE,
    NetconfFramingCodec,
    NetconfSession,
    NetconfSessionConfig,
    NetconfSessionError,
    NetconfSessionState,
    NetconfSshContext,
)

_ROOT = Path(__file__).parents[1]
_FIXTURE_DIR = Path(__file__).parent / "fixtures" / "netconf"
_PROFILE_PATH = Path(__file__).parent / "cases" / "netconf-session-profile.json"


def _wire(name: str) -> bytes:
    return (_FIXTURE_DIR / name).read_bytes()


def _hello_payload(name: str) -> bytes:
    wire = _wire(name)
    if not wire.endswith(NETCONF_EOM):
        raise AssertionError(f"{name} is not an EOM-framed hello")
    return wire[: -len(NETCONF_EOM)]


def _rpc(
    message_id: str,
    operation: str = "get",
    *,
    operation_namespace: str | None = None,
) -> bytes:
    namespace = f' xmlns="{operation_namespace}"' if operation_namespace else ""
    return (
        f'<rpc xmlns="{NETCONF_XML_NAMESPACE}" message-id="{message_id}">'
        f"<{operation}{namespace}/></rpc>"
    ).encode()


def _reply(message_id: str, result: str = "<ok/>") -> bytes:
    return (
        f'<rpc-reply xmlns="{NETCONF_XML_NAMESPACE}" message-id="{message_id}">{result}</rpc-reply>'
    ).encode()


def _rpc_error_reply(message_id: str) -> bytes:
    return (
        f'<rpc-reply xmlns="{NETCONF_XML_NAMESPACE}" message-id="{message_id}">'
        "<rpc-error>"
        "<error-type>protocol</error-type>"
        "<error-tag>invalid-value</error-tag>"
        "<error-severity>error</error-severity>"
        "<error-app-tag>fixture-invalid-target</error-app-tag>"
        "<error-path>/rpc/edit-config/target</error-path>"
        '<error-message xml:lang="en">invalid target</error-message>'
        "<error-info><bad-element>target</bad-element></error-info>"
        "</rpc-error>"
        "</rpc-reply>"
    ).encode()


def _notification(sequence: int) -> bytes:
    return (
        f'<notification xmlns="{NETCONF_NOTIFICATION_1_0}">'
        "<eventTime>2026-07-30T04:00:00Z</eventTime>"
        f'<fixture-event xmlns="urn:netverify:test">event-{sequence}</fixture-event>'
        "</notification>"
    ).encode()


def _context() -> NetconfSshContext:
    return NetconfSshContext(
        endpoint_id="endpoint-netconf-001",
        remote_host="192.0.2.10",
        remote_port=NETCONF_SSH_PORT,
        subsystem=NETCONF_SSH_SUBSYSTEM,
        host_key_verified=True,
        host_key_fingerprint="SHA256:fixture-host-key",
        authenticated=True,
        credential_ref="credential-ref:test-only",
    )


class ScriptedSshTransport:
    def __init__(self, context: NetconfSshContext | None = None) -> None:
        self.context = context or _context()
        self.opened_subsystems: list[str] = []
        self.writes: list[bytes] = []
        self.read_sizes: list[int] = []
        self.close_calls = 0
        self.open_error: Exception | None = None
        self._reads: asyncio.Queue[bytes | Exception] = asyncio.Queue()

    def push(self, value: bytes | Exception) -> None:
        self._reads.put_nowait(value)

    async def open_subsystem(self, subsystem: str) -> None:
        self.opened_subsystems.append(subsystem)
        if self.open_error is not None:
            raise self.open_error

    async def read(self, max_bytes: int) -> bytes:
        self.read_sizes.append(max_bytes)
        value = await self._reads.get()
        if isinstance(value, Exception):
            raise value
        return value

    async def write(self, data: bytes) -> None:
        self.writes.append(bytes(data))

    async def close(self) -> None:
        self.close_calls += 1


def _server_codec() -> tuple[NetconfFramingCodec, bytes]:
    server = NetconfFramingCodec()
    server_hello = server.encode_hello(_hello_payload("server-hello-base11.wire"))
    client_messages = server.feed(_wire("client-hello-base11.wire"))
    if len(client_messages) != 1 or not client_messages[0].is_hello:
        raise AssertionError("client hello fixture did not initialize the server codec")
    return server, server_hello


async def _wait_until(predicate: object, *, turns: int = 200) -> None:
    for _ in range(turns):
        if predicate():  # type: ignore[operator]
            return
        await asyncio.sleep(0)
    raise AssertionError("condition did not become true")


async def _open_session(
    *,
    context: NetconfSshContext | None = None,
    config: NetconfSessionConfig | None = None,
) -> tuple[NetconfSession, ScriptedSshTransport, NetconfFramingCodec]:
    server, server_hello = _server_codec()
    transport = ScriptedSshTransport(context)
    transport.push(server_hello)
    session = NetconfSession(
        transport,
        _hello_payload("client-hello-base11.wire"),
        config=config,
    )
    hello = await session.start()
    if hello.session_id != "101":
        raise AssertionError("server hello fixture session-id changed")
    return session, transport, server


class NetconfSessionTests(unittest.IsolatedAsyncioTestCase):
    def test_executable_profile_binds_session_codec_and_fixture_inputs(self) -> None:
        profile = json.loads(_PROFILE_PATH.read_text(encoding="utf-8"))
        codec_profile = profile["codec_profile"]
        fixture = profile["fixture_manifest"]

        self.assertEqual(
            NetconfSessionConfig(**profile["session"]),
            NetconfSessionConfig(),
        )
        self.assertEqual(profile["ssh_contract"]["remote_port"], NETCONF_SSH_PORT)
        self.assertEqual(profile["ssh_contract"]["subsystem"], NETCONF_SSH_SUBSYSTEM)
        for binding in (codec_profile, fixture):
            path = _ROOT / binding["path"]
            self.assertEqual(
                hashlib.sha256(path.read_bytes()).hexdigest(),
                binding["sha256"],
            )
        self.assertFalse(profile["network_side_effects"])

    async def test_verified_subsystem_hello_and_rpc_happy_path(self) -> None:
        session, transport, server = await _open_session()

        rpc_task = asyncio.create_task(session.rpc(_rpc("401")))
        await _wait_until(lambda: len(transport.writes) == 2)
        transport.push(server.encode_message(_reply("401", "<data><interfaces/></data>")))
        reply = await rpc_task

        self.assertEqual(transport.opened_subsystems, [NETCONF_SSH_SUBSYSTEM])
        self.assertEqual(transport.writes[0], _wire("client-hello-base11.wire"))
        self.assertEqual(session.state, NetconfSessionState.OPEN)
        self.assertEqual(reply.message.message_id, "401")
        self.assertEqual(reply.result_names, ("data",))
        self.assertTrue(reply.successful)
        await session.close()
        self.assertEqual(session.state, NetconfSessionState.CLOSED)
        self.assertEqual(transport.close_calls, 1)

    async def test_approved_read_and_subscription_operations_reach_transport(self) -> None:
        session, transport, server = await _open_session()
        approved = (
            ("411", "get", None),
            ("412", "get-config", None),
            ("413", "create-subscription", NETCONF_NOTIFICATION_1_0),
            ("414", "close-session", None),
        )
        self.assertEqual(
            NETCONF_READ_OPERATIONS,
            frozenset(operation for _, operation, _ in approved),
        )

        for write_count, (message_id, operation, namespace) in enumerate(
            approved,
            start=2,
        ):
            rpc_task = asyncio.create_task(
                session.rpc(
                    _rpc(
                        message_id,
                        operation,
                        operation_namespace=namespace,
                    )
                )
            )
            await _wait_until(
                lambda expected_write_count=write_count: len(transport.writes)
                == expected_write_count
            )
            transport.push(server.encode_message(_reply(message_id)))
            reply = await rpc_task
            self.assertTrue(reply.successful)

        self.assertEqual(session.state, NetconfSessionState.CLOSED)
        self.assertEqual(transport.close_calls, 1)

    async def test_pipelined_out_of_order_replies_correlate_by_message_id(self) -> None:
        session, transport, server = await _open_session()

        first = asyncio.create_task(session.rpc(_rpc("501")))
        second = asyncio.create_task(session.rpc(_rpc("502", "get-config")))
        await _wait_until(lambda: len(transport.writes) == 3)
        transport.push(
            server.encode_message(_reply("502", "<data><second/></data>"))
            + server.encode_message(_reply("501", "<data><first/></data>"))
        )
        first_reply, second_reply = await asyncio.gather(first, second)

        self.assertEqual(first_reply.message.message_id, "501")
        self.assertEqual(second_reply.message.message_id, "502")
        self.assertEqual(session.pending_count, 0)
        await session.close()

    async def test_rpc_error_fields_are_structured_and_raw_reply_is_preserved(self) -> None:
        session, transport, server = await _open_session()

        rpc_task = asyncio.create_task(session.rpc(_rpc("601", "get-config")))
        await _wait_until(lambda: len(transport.writes) == 2)
        payload = _rpc_error_reply("601")
        transport.push(server.encode_message(payload))
        reply = await rpc_task

        self.assertFalse(reply.successful)
        self.assertEqual(reply.message.payload, payload)
        self.assertEqual(len(reply.errors), 1)
        error = reply.errors[0]
        self.assertEqual(error.error_type, "protocol")
        self.assertEqual(error.error_tag, "invalid-value")
        self.assertEqual(error.error_severity, "error")
        self.assertEqual(error.error_app_tag, "fixture-invalid-target")
        self.assertEqual(error.error_path, "/rpc/edit-config/target")
        self.assertEqual(error.error_message, "invalid target")
        self.assertEqual(error.error_message_language, "en")
        self.assertIn(b"bad-element", error.error_info_xml or b"")
        await session.close()

    async def test_notification_delivery_is_independent_of_rpc_correlation(self) -> None:
        session, transport, server = await _open_session()

        rpc_task = asyncio.create_task(session.rpc(_rpc("701")))
        await _wait_until(lambda: len(transport.writes) == 2)
        transport.push(
            server.encode_message(_notification(1))
            + server.encode_message(_reply("701", "<data><value>ok</value></data>"))
        )

        notification = await session.receive_notification(timeout_seconds=1)
        reply = await rpc_task
        self.assertEqual(notification.root_name, "notification")
        self.assertEqual(reply.message.message_id, "701")
        self.assertEqual(session.notification_count, 0)
        await session.close()

    async def test_unverified_context_is_rejected_before_subsystem_open(self) -> None:
        mutations = (
            (
                {"remote_port": 22},
                "NETCONF_SSH_PORT_INVALID",
            ),
            (
                {"subsystem": "shell"},
                "NETCONF_SSH_SUBSYSTEM_INVALID",
            ),
            (
                {"host_key_verified": False},
                "NETCONF_SSH_HOST_KEY_REQUIRED",
            ),
            (
                {"authenticated": False},
                "NETCONF_SSH_AUTH_REQUIRED",
            ),
            (
                {"credential_ref": " "},
                "NETCONF_SSH_CREDENTIAL_REF_REQUIRED",
            ),
        )
        for changes, expected_code in mutations:
            with self.subTest(expected_code=expected_code):
                transport = ScriptedSshTransport(replace(_context(), **changes))
                session = NetconfSession(
                    transport,
                    _hello_payload("client-hello-base11.wire"),
                )

                with self.assertRaises(NetconfSessionError) as caught:
                    await session.start()

                self.assertEqual(caught.exception.code, expected_code)
                self.assertEqual(session.state, NetconfSessionState.FAILED)
                self.assertEqual(transport.opened_subsystems, [])
                self.assertEqual(transport.writes, [])

    async def test_subsystem_open_failure_is_stable_and_closes_transport(self) -> None:
        transport = ScriptedSshTransport()
        transport.open_error = OSError("fixture open failure")
        session = NetconfSession(
            transport,
            _hello_payload("client-hello-base11.wire"),
        )

        with self.assertRaises(NetconfSessionError) as caught:
            await session.start()

        self.assertEqual(caught.exception.code, "NETCONF_SSH_OPEN_FAILED")
        self.assertEqual(session.state, NetconfSessionState.FAILED)
        self.assertEqual(transport.opened_subsystems, [NETCONF_SSH_SUBSYSTEM])
        self.assertEqual(transport.writes, [])
        self.assertEqual(transport.close_calls, 1)

    async def test_notification_receive_requires_an_open_session(self) -> None:
        session = NetconfSession(
            ScriptedSshTransport(),
            _hello_payload("client-hello-base11.wire"),
        )

        with self.assertRaises(NetconfSessionError) as caught:
            await session.receive_notification()

        self.assertEqual(caught.exception.code, "NETCONF_SESSION_NOT_OPEN")

    async def test_duplicate_and_pending_limit_reject_before_extra_write(self) -> None:
        session, transport, server = await _open_session(
            config=NetconfSessionConfig(max_pending_rpcs=1)
        )
        first = asyncio.create_task(session.rpc(_rpc("801")))
        await _wait_until(lambda: len(transport.writes) == 2)

        with self.assertRaises(NetconfSessionError) as limit:
            await session.rpc(_rpc("802"))
        self.assertEqual(limit.exception.code, "NETCONF_PENDING_RPC_LIMIT")
        self.assertEqual(len(transport.writes), 2)

        transport.push(server.encode_message(_reply("801")))
        self.assertTrue((await first).has_ok)
        await session.close()

        duplicate_session, duplicate_transport, duplicate_server = await _open_session()
        pending = asyncio.create_task(duplicate_session.rpc(_rpc("803")))
        await _wait_until(lambda: len(duplicate_transport.writes) == 2)
        with self.assertRaises(NetconfSessionError) as duplicate:
            await duplicate_session.rpc(_rpc("803"))
        self.assertEqual(duplicate.exception.code, "NETCONF_MESSAGE_ID_IN_USE")
        self.assertEqual(len(duplicate_transport.writes), 2)
        duplicate_transport.push(duplicate_server.encode_message(_reply("803")))
        await pending
        await duplicate_session.close()

    async def test_rpc_timeout_fails_closed_and_releases_transport(self) -> None:
        session, transport, _ = await _open_session()

        with self.assertRaises(NetconfSessionError) as caught:
            await session.rpc(_rpc("901"), timeout_seconds=0.01)

        self.assertEqual(caught.exception.code, "NETCONF_RPC_TIMEOUT")
        self.assertEqual(caught.exception.message_id, "901")
        self.assertEqual(session.state, NetconfSessionState.FAILED)
        self.assertEqual(session.pending_count, 0)
        self.assertEqual(transport.close_calls, 1)

    async def test_rpc_cancellation_fails_closed(self) -> None:
        session, transport, _ = await _open_session()
        rpc_task = asyncio.create_task(session.rpc(_rpc("1001")))
        await _wait_until(lambda: len(transport.writes) == 2)

        rpc_task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await rpc_task
        await session.wait_terminated()

        self.assertEqual(session.state, NetconfSessionState.FAILED)
        self.assertEqual(session.failure.code, "NETCONF_RPC_CANCELLED")
        self.assertEqual(transport.close_calls, 1)

    async def test_unknown_reply_message_id_fails_every_pending_rpc(self) -> None:
        session, transport, server = await _open_session()
        pending = asyncio.create_task(session.rpc(_rpc("1101")))
        await _wait_until(lambda: len(transport.writes) == 2)

        transport.push(server.encode_message(_reply("unknown")))
        with self.assertRaises(NetconfSessionError) as caught:
            await pending
        await session.wait_terminated()

        self.assertEqual(caught.exception.code, "NETCONF_REPLY_MESSAGE_ID_UNKNOWN")
        self.assertEqual(caught.exception.message_id, "1101")
        self.assertEqual(session.failure.message_id, "unknown")
        self.assertEqual(session.state, NetconfSessionState.FAILED)

    async def test_notification_queue_overflow_fails_closed_without_silent_drop(self) -> None:
        session, transport, server = await _open_session(
            config=NetconfSessionConfig(max_notification_queue=1)
        )
        transport.push(
            server.encode_message(_notification(1)) + server.encode_message(_notification(2))
        )
        await session.wait_terminated()

        self.assertEqual(session.state, NetconfSessionState.FAILED)
        self.assertEqual(session.failure.code, "NETCONF_NOTIFICATION_QUEUE_LIMIT")
        first = await session.receive_notification()
        self.assertIn(b"event-1", first.payload)
        with self.assertRaises(NetconfSessionError) as terminal:
            await session.receive_notification()
        self.assertEqual(terminal.exception.code, "NETCONF_NOTIFICATION_QUEUE_LIMIT")

    async def test_write_and_multi_operation_rpc_are_blocked_before_wire(self) -> None:
        session, transport, _ = await _open_session()
        prohibited = (
            (
                _rpc("1201", "edit-config"),
                "NETCONF_RPC_OPERATION_NOT_ALLOWED",
            ),
            (
                (
                    f'<rpc xmlns="{NETCONF_XML_NAMESPACE}" message-id="1202">'
                    "<get/><edit-config/>"
                    "</rpc>"
                ).encode(),
                "NETCONF_RPC_OPERATION_COUNT_INVALID",
            ),
        )

        for payload, expected_code in prohibited:
            with self.subTest(expected_code=expected_code):
                with self.assertRaises(NetconfSessionError) as caught:
                    await session.rpc(payload)
                self.assertEqual(caught.exception.code, expected_code)

        self.assertEqual(len(transport.writes), 1)
        self.assertEqual(session.state, NetconfSessionState.OPEN)
        await session.close()

    async def test_peer_eof_fails_open_session_and_closes_transport(self) -> None:
        session, transport, _ = await _open_session()

        transport.push(b"")
        await session.wait_terminated()

        self.assertEqual(session.state, NetconfSessionState.FAILED)
        self.assertEqual(session.failure.code, "NETCONF_TRANSPORT_EOF")
        self.assertEqual(transport.close_calls, 1)

    async def test_hello_timeout_never_exposes_an_open_session(self) -> None:
        transport = ScriptedSshTransport()
        session = NetconfSession(
            transport,
            _hello_payload("client-hello-base11.wire"),
            config=NetconfSessionConfig(hello_timeout_seconds=0.01),
        )

        with self.assertRaises(NetconfSessionError) as caught:
            await session.start()

        self.assertEqual(caught.exception.code, "NETCONF_HELLO_TIMEOUT")
        self.assertEqual(session.state, NetconfSessionState.FAILED)
        self.assertEqual(transport.opened_subsystems, [NETCONF_SSH_SUBSYSTEM])
        self.assertEqual(transport.close_calls, 1)


if __name__ == "__main__":
    unittest.main()
