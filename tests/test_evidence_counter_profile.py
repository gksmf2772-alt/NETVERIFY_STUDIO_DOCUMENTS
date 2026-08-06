from __future__ import annotations

import json
import sqlite3
import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory

from netverify.domain import RunState
from netverify.engine import CreateRun, RepositoryRunStateService, TransitionRun
from netverify.evidence import (
    CardinalityTransform,
    CommitRunEvidence,
    CounterChain,
    CounterDirection,
    CounterEpoch,
    CounterEvidenceError,
    CounterEvidenceProfile,
    CounterEvidenceSnapshot,
    CounterFilter,
    CounterInterval,
    CounterProvider,
    CounterReason,
    CounterSample,
    CounterStageProfile,
    CounterStatus,
    CounterUnit,
    RepositoryCounterEvidenceService,
    RepositoryEvidenceService,
    SaveScenarioVersion,
    StageRequirement,
    compare_counter_samples,
    counter_sample_from_payload,
    counter_sample_to_payload,
    counter_snapshot_to_payload,
)
from netverify.storage import (
    CounterEvidenceStore,
    ProjectRecord,
    RepositoryError,
    SqliteRepository,
    new_uuid7,
)


class _IdSequence:
    def __init__(self) -> None:
        self._next = 1

    def __call__(self) -> str:
        value = self._next
        self._next += 1
        return new_uuid7(unix_ms=1_721_100_000_000 + value, random_bits=value)


class CounterProfileTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary_directory = TemporaryDirectory()
        self.database_path = Path(self._temporary_directory.name) / "counter.sqlite3"
        self.ids = _IdSequence()
        self.repository = SqliteRepository(self.database_path)
        self.project_id = self.ids()
        self.repository.add_project(
            ProjectRecord(
                id=self.project_id,
                name="counter profile",
                owner="operator",
                timezone="UTC",
            )
        )
        self.runs = RepositoryRunStateService(self.repository, id_factory=self.ids)
        self.manifests = RepositoryEvidenceService(
            self.repository,
            self.repository,
            id_factory=self.ids,
            clock_ns=lambda: 1_721_100_000_000_000_000,
        )
        scenario = self.manifests.save_scenario_version(
            SaveScenarioVersion(
                project_id=self.project_id,
                scenario_id=self.ids(),
                schema_version="1.0",
                canonical_yaml='schema_version: "1.0"\nid: counter-profile\n',
                created_by="operator",
            )
        )
        run = self.runs.create_run(
            CreateRun(
                project_id=self.project_id,
                scenario_version_id=scenario.id,
                seed=11,
            )
        )
        self.run = self.runs.transition_run(
            TransitionRun(
                run_id=run.id,
                expected_state=RunState.QUEUED,
                expected_state_version=0,
                next_state=RunState.CANCELLED,
                idempotency_key="counter-fixture-cancel",
                reason_code="USER_CANCELLED_BEFORE_PREFLIGHT",
            )
        ).run
        self.window_id = self.ids()
        self.service = RepositoryCounterEvidenceService(
            self.repository,
            id_factory=self.ids,
            clock_ns=lambda: 1_721_100_000_000_000_100,
        )
        self.assertIsInstance(self.repository, CounterEvidenceStore)

    def tearDown(self) -> None:
        self.repository.close()
        self._temporary_directory.cleanup()

    def _profile(self) -> CounterEvidenceProfile:
        return CounterEvidenceProfile(
            profile_id="PROFILE.COUNTER.CLIENT.LOCAL.V1",
            stages=(
                CounterStageProfile(
                    "generator_datagram",
                    CounterChain.TRANSPORT,
                    CounterUnit.DATAGRAM,
                    StageRequirement.NOT_APPLICABLE,
                ),
                CounterStageProfile(
                    "parser_message",
                    CounterChain.SEMANTIC,
                    CounterUnit.MESSAGE,
                    StageRequirement.OPTIONAL,
                ),
                CounterStageProfile(
                    "queue_datagram",
                    CounterChain.TRANSPORT,
                    CounterUnit.DATAGRAM,
                    StageRequirement.REQUIRED,
                ),
                CounterStageProfile(
                    "storage_row",
                    CounterChain.SEMANTIC,
                    CounterUnit.ROW,
                    StageRequirement.REQUIRED,
                ),
            ),
        )

    def _sample(
        self,
        stage: str,
        chain: CounterChain,
        unit: CounterUnit,
        provider: CounterProvider,
        status: CounterStatus,
        value: int | float | None,
        reason: CounterReason | None,
        *,
        interface: str | None = None,
        interface_reason: CounterReason | None = None,
    ) -> CounterSample:
        return CounterSample(
            stage=stage,
            chain=chain,
            host_id="host-local-1",
            measurement_window_id=self.window_id,
            window_sequence=4,
            provider=provider,
            version="provider-build-1.2.3",
            privilege="standard-user",
            deployment_conditions=(
                ("platform", "windows-11-x64"),
                ("process_model", "same-host-independent-process"),
            ),
            interface=interface,
            interface_reason=(
                CounterReason("INTERFACE_NOT_APPLICABLE", "application-local stage")
                if interface is None and interface_reason is None
                else interface_reason
            ),
            direction=CounterDirection.INTERNAL,
            unit=unit,
            filter=CounterFilter.from_expression("run_id == fixture-run"),
            interval=CounterInterval(10_000, 20_000),
            epoch=CounterEpoch("monotonic", "host-local-epoch-1"),
            value=value,
            status=status,
            reason=reason,
        )

    def _snapshot(self) -> CounterEvidenceSnapshot:
        return CounterEvidenceSnapshot(
            self._profile(),
            (
                self._sample(
                    "generator_datagram",
                    CounterChain.TRANSPORT,
                    CounterUnit.DATAGRAM,
                    CounterProvider.LEDGER,
                    CounterStatus.NOT_APPLICABLE,
                    None,
                    CounterReason("GENERATOR_ABSENT", "client profile has no generator"),
                ),
                self._sample(
                    "parser_message",
                    CounterChain.SEMANTIC,
                    CounterUnit.MESSAGE,
                    CounterProvider.PARSER,
                    CounterStatus.UNKNOWN,
                    None,
                    CounterReason("PROVIDER_UNAVAILABLE", "parser counter unavailable"),
                ),
                self._sample(
                    "queue_datagram",
                    CounterChain.TRANSPORT,
                    CounterUnit.DATAGRAM,
                    CounterProvider.QUEUE,
                    CounterStatus.KNOWN,
                    20,
                    None,
                    interface="if-index-7",
                ),
                self._sample(
                    "storage_row",
                    CounterChain.SEMANTIC,
                    CounterUnit.ROW,
                    CounterProvider.STORAGE,
                    CounterStatus.KNOWN,
                    18,
                    None,
                ),
            ),
        )

    def test_json_sqlite_manifest_round_trip_is_lossless(self) -> None:
        snapshot = self._snapshot()

        recorded = self.service.record_snapshot(self.run.id, snapshot)
        loaded = self.service.get_snapshot(
            self.run.id,
            snapshot.profile.profile_id,
            self.window_id,
            4,
        )

        self.assertEqual(recorded, snapshot)
        self.assertEqual(loaded, snapshot)
        self.assertEqual(counter_snapshot_to_payload(loaded), counter_snapshot_to_payload(snapshot))

        committed = self.manifests.commit_run_evidence(
            CommitRunEvidence(
                run_id=self.run.id,
                test_case_id="CASE-EVIDENCE-COUNTER-PROFILE",
                parameter_hash="c" * 64,
                inventory_snapshot={"project_id": self.project_id},
                actor="operator",
                idempotency_key="counter-profile-manifest",
                counter_evidence=loaded,
            )
        )
        manifest_payload = json.loads(committed.manifest.manifest_json)
        self.assertEqual(
            manifest_payload["counter_evidence"],
            counter_snapshot_to_payload(snapshot),
        )
        self.assertEqual(manifest_payload["completeness"]["counter_evidence"], "known")
        self.assertTrue(self.manifests.verify_manifest(self.run.id).valid)

        self.repository.close()
        reopened = SqliteRepository(self.database_path)
        reopened_service = RepositoryCounterEvidenceService(reopened)
        self.assertEqual(reopened.diagnostics.schema_version, 9)
        self.assertEqual(
            reopened_service.get_snapshot(
                self.run.id,
                snapshot.profile.profile_id,
                self.window_id,
                4,
            ),
            snapshot,
        )
        self.assertTrue(
            RepositoryEvidenceService(reopened, reopened).verify_manifest(self.run.id).valid
        )
        reopened.close()

    def test_status_interface_profile_and_payload_mutations_fail_closed(self) -> None:
        snapshot = self._snapshot()
        known = snapshot.samples[2]
        unknown = snapshot.samples[1]

        invalid_mutations = (
            lambda: replace(known, reason=CounterReason("BAD", "known has reason")),
            lambda: replace(unknown, value=0),
            lambda: replace(unknown, reason=None),
            lambda: replace(known, interface="unknown", interface_reason=None),
            lambda: replace(known, interface=None, interface_reason=None),
            lambda: replace(known, deployment_conditions=()),
        )
        for mutation in invalid_mutations:
            with self.subTest(mutation=mutation):
                with self.assertRaises(CounterEvidenceError):
                    mutation()

        with self.assertRaises(CounterEvidenceError):
            CounterEvidenceSnapshot(snapshot.profile, snapshot.samples[1:])
        with self.assertRaises(CounterEvidenceError):
            CounterEvidenceSnapshot(
                snapshot.profile,
                (replace(snapshot.samples[0], status=CounterStatus.UNKNOWN), *snapshot.samples[1:]),
            )

        payload = counter_sample_to_payload(known)
        for key in payload:
            with self.subTest(missing=key):
                mutated = {name: value for name, value in payload.items() if name != key}
                with self.assertRaises(CounterEvidenceError):
                    counter_sample_from_payload(mutated)

    def test_transport_and_semantic_units_require_approved_transform(self) -> None:
        snapshot = self._snapshot()
        transport = snapshot.samples[2]
        semantic = replace(
            snapshot.samples[1],
            status=CounterStatus.KNOWN,
            value=10,
            reason=None,
        )

        with self.assertRaises(CounterEvidenceError) as direct:
            compare_counter_samples(transport, semantic)
        self.assertEqual(direct.exception.code, "COUNTER_UNIT_COMPARISON_FORBIDDEN")

        transform = CardinalityTransform(
            transform_id="TRANSFORM.DATAGRAM.TO.MESSAGE.2TO1",
            profile_id=snapshot.profile.profile_id,
            source_chain=CounterChain.TRANSPORT,
            source_unit=CounterUnit.DATAGRAM,
            target_chain=CounterChain.SEMANTIC,
            target_unit=CounterUnit.MESSAGE,
            numerator=1,
            denominator=2,
        )
        comparison = compare_counter_samples(
            transport,
            semantic,
            transform=transform,
        )
        self.assertEqual(comparison.normalized_left_value, 10)
        self.assertEqual(comparison.delta, 0)
        self.assertEqual(comparison.transform_id, "TRANSFORM.DATAGRAM.TO.MESSAGE.2TO1")

        same = compare_counter_samples(transport, replace(transport, value=18))
        self.assertEqual(same.delta, -2)
        with self.assertRaises(CounterEvidenceError) as mismatch:
            compare_counter_samples(
                transport,
                semantic,
                transform=replace(transform, target_unit=CounterUnit.ROW),
            )
        self.assertEqual(mismatch.exception.code, "COUNTER_TRANSFORM_MISMATCH")

    def test_sqlite_projection_mutation_and_missing_run_are_atomic(self) -> None:
        snapshot = self._snapshot()
        self.service.record_snapshot(self.run.id, snapshot)
        stored = self.repository.list_counter_samples(
            self.run.id,
            snapshot.profile.profile_id,
            self.window_id,
            4,
        )
        profile = self.repository.get_counter_profile(snapshot.profile.profile_id)
        self.assertIsNotNone(profile)

        with self.assertRaises(RepositoryError):
            self.repository.add_counter_snapshot(
                profile,
                (replace(stored[0], id=self.ids(), stage="mutated-stage"),),
            )

        missing_run = self.ids()
        missing_run_records = tuple(
            replace(
                record,
                id=self.ids(),
                run_id=missing_run,
            )
            for record in stored
        )
        with self.assertRaises(RepositoryError):
            self.repository.add_counter_snapshot(profile, missing_run_records)
        self.assertEqual(
            self.repository.list_counter_samples(
                missing_run,
                snapshot.profile.profile_id,
                self.window_id,
                4,
            ),
            (),
        )

        changed_window = self.ids()
        changed_profile = replace(
            snapshot.profile,
            stages=tuple(
                replace(stage, requirement=StageRequirement.OPTIONAL)
                if stage.stage == "queue_datagram"
                else stage
                for stage in snapshot.profile.stages
            ),
        )
        changed_snapshot = CounterEvidenceSnapshot(
            changed_profile,
            tuple(
                replace(sample, measurement_window_id=changed_window) for sample in snapshot.samples
            ),
        )
        with self.assertRaises(CounterEvidenceError) as profile_conflict:
            self.service.record_snapshot(self.run.id, changed_snapshot)
        self.assertEqual(profile_conflict.exception.code, "COUNTER_EVIDENCE_CONFLICT")

    def test_schema_v8_workspace_migrates_to_counter_schema_v9(self) -> None:
        self.repository.close()
        connection = sqlite3.connect(self.database_path)
        connection.executescript(
            """
            DROP TABLE counter_sample;
            DROP TABLE counter_profile;
            UPDATE repository_schema SET version = 8 WHERE singleton = 1;
            """
        )
        connection.close()

        reopened = SqliteRepository(self.database_path)
        self.assertEqual(reopened.diagnostics.schema_version, 9)
        self.assertIsNone(reopened.get_counter_profile("missing-profile"))
        reopened.close()


if __name__ == "__main__":
    unittest.main()
