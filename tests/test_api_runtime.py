from __future__ import annotations

import hashlib
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from netverify.api import ApiRuntimeError, RepositoryApiRuntime, StoredApiResponse
from netverify.storage import (
    ApiAuditRecord,
    ApiRuntimeStore,
    RepositoryError,
    SqliteRepository,
    canonical_json,
    new_uuid7,
)


class _IdSequence:
    def __init__(self) -> None:
        self._next = 1

    def __call__(self) -> str:
        sequence = self._next
        self._next += 1
        return new_uuid7(
            unix_ms=1_720_800_000_000 + sequence,
            random_bits=sequence,
        )


class _Clock:
    def __init__(self) -> None:
        self._next = 1_720_800_000_000_000_000

    def __call__(self) -> int:
        value = self._next
        self._next += 1
        return value


class ApiRuntimeTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary_directory = TemporaryDirectory()
        self.database_path = Path(self._temporary_directory.name) / "api-runtime.sqlite3"
        self.repository = SqliteRepository(self.database_path)
        self.ids = _IdSequence()
        self.clock = _Clock()
        self.runtime = RepositoryApiRuntime(
            self.repository,
            id_factory=self.ids,
            clock_ns=self.clock,
        )
        self.assertIsInstance(self.repository, ApiRuntimeStore)

    def tearDown(self) -> None:
        self.repository.close()
        self._temporary_directory.cleanup()

    def test_command_response_is_durable_and_conflicts_remain_fail_closed(self) -> None:
        command_hash = hashlib.sha256(b"command").hexdigest()
        reservation, replayed = self.runtime.reserve_command(
            idempotency_key="create-project",
            command_hash=command_hash,
        )
        completed = self.runtime.complete_command(
            reservation,
            StoredApiResponse(
                status=201,
                body={"project": {"id": "fixture"}},
                headers={"ETag": '"0"'},
            ),
        )

        replay, exists = self.runtime.reserve_command(
            idempotency_key="create-project",
            command_hash=command_hash,
        )
        restored = self.runtime.response_from_record(replay)

        self.assertFalse(replayed)
        self.assertTrue(exists)
        self.assertEqual(replay, completed)
        self.assertEqual(restored.status, 201)
        self.assertEqual(restored.body["project"]["id"], "fixture")

        self.repository.close()
        reopened = SqliteRepository(self.database_path)
        reopened_runtime = RepositoryApiRuntime(reopened)
        durable, exists = reopened_runtime.reserve_command(
            idempotency_key="create-project",
            command_hash=command_hash,
        )
        self.assertTrue(exists)
        self.assertEqual(
            reopened_runtime.response_from_record(durable),
            restored,
        )
        reopened.close()

    def test_in_progress_command_has_no_response_and_prevents_blind_retry(self) -> None:
        command_hash = hashlib.sha256(b"ambiguous").hexdigest()
        self.runtime.reserve_command(
            idempotency_key="ambiguous-command",
            command_hash=command_hash,
        )
        existing, replayed = self.runtime.reserve_command(
            idempotency_key="ambiguous-command",
            command_hash=command_hash,
        )

        self.assertTrue(replayed)
        with self.assertRaises(ApiRuntimeError) as caught:
            self.runtime.response_from_record(existing)
        self.assertEqual(caught.exception.code, "API_COMMAND_IN_PROGRESS")

    def test_audit_hash_chain_and_event_log_survive_reopen(self) -> None:
        first = self.runtime.append_audit(
            request_id="request-1",
            actor="interactive-process:1",
            action="POST",
            target="/v1/projects",
            outcome="SUCCEEDED",
            status=201,
            error_code=None,
            details_redacted={"resource": "project"},
        )
        second = self.runtime.append_audit(
            request_id="request-2",
            actor="interactive-process:1",
            action="POST",
            target="/v1/runs/id/transitions",
            outcome="FAILED",
            status=409,
            error_code="VERSION_CONFLICT",
            details_redacted={"resource": "run"},
        )
        control = self.runtime.publish_event(
            event_class="control",
            kind="run.state",
            payload={"state": "RUNNING"},
        )
        error = self.runtime.publish_event(
            event_class="error",
            kind="run.error",
            payload={"code": "TOOL_ERROR"},
        )

        self.assertEqual(first.prev_hash, "0" * 64)
        self.assertEqual(second.prev_hash, first.entry_hash)
        self.assertEqual([item.id for item in self.runtime.list_audit()], [first.id, second.id])
        self.assertEqual(
            [item.sequence for item in self.runtime.query_events()],
            [control.sequence, error.sequence],
        )

        self.repository.close()
        reopened = SqliteRepository(self.database_path)
        restored = RepositoryApiRuntime(reopened)
        self.assertEqual(restored.list_audit()[-1].entry_hash, second.entry_hash)
        self.assertEqual(
            [item.kind for item in restored.query_events()],
            ["run.state", "run.error"],
        )
        reopened.close()

    def test_slow_consumer_samples_only_bulk_and_keeps_priority_events(self) -> None:
        for index in range(8):
            self.runtime.publish_event(
                event_class="bulk",
                kind="counter.update",
                payload={"index": index},
            )
        for event_class in ("control", "error", "assertion"):
            self.runtime.publish_event(
                event_class=event_class,
                kind=f"{event_class}.fixture",
                payload={"class": event_class},
            )

        stream = self.runtime.open_stream(max_buffer=4)
        batch = stream.next_batch()

        self.assertEqual(len(batch.events), 4)
        self.assertEqual(
            {item.event_class for item in batch.events if item.event_class != "bulk"},
            {"control", "error", "assertion"},
        )
        self.assertEqual(batch.dropped_bulk_count, 7)
        self.assertEqual(batch.next_sequence, 11)
        self.assertEqual(len(self.runtime.query_events()), 11)

    def test_repository_rejects_audit_tampering(self) -> None:
        record_id = self.ids()
        payload = {
            "action": "POST",
            "actor": "interactive-process:1",
            "details_redacted": {},
            "error_code": None,
            "id": record_id,
            "outcome": "SUCCEEDED",
            "prev_hash": "0" * 64,
            "request_id": "request-tamper",
            "status": 201,
            "target": "/v1/projects",
            "timestamp_ns": self.clock(),
        }
        with self.assertRaises(RepositoryError) as caught:
            self.repository.append_api_audit(
                ApiAuditRecord(
                    id=record_id,
                    request_id="request-tamper",
                    actor="interactive-process:1",
                    action="POST",
                    target="/v1/projects",
                    outcome="SUCCEEDED",
                    status=201,
                    error_code=None,
                    details_redacted_json=canonical_json({}),
                    timestamp_ns=payload["timestamp_ns"],
                    prev_hash="0" * 64,
                    entry_hash="f" * 64,
                )
            )
        self.assertEqual(caught.exception.code, "REPOSITORY_HASH_MISMATCH")

    def test_event_payload_and_stream_limits_are_bounded(self) -> None:
        with self.assertRaises(ApiRuntimeError) as payload:
            self.runtime.publish_event(
                event_class="bulk",
                kind="oversized",
                payload={"value": "x" * 9000},
            )
        self.assertEqual(payload.exception.code, "API_EVENT_PAYLOAD_LIMIT")
        with self.assertRaises(ApiRuntimeError) as buffer:
            self.runtime.open_stream(max_buffer=51)
        self.assertEqual(buffer.exception.code, "API_EVENT_BUFFER_INVALID")


if __name__ == "__main__":
    unittest.main()
