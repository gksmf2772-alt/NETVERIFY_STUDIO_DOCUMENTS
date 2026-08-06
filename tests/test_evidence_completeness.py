from __future__ import annotations

import copy
import hashlib
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from netverify.domain import RunState
from netverify.engine import CreateRun, RepositoryRunStateService, TransitionRun
from netverify.evidence import (
    CommitRunEvidence,
    CompletenessError,
    CompletenessImpact,
    CompletenessReason,
    EvidenceCompletenessProfile,
    EvidenceKind,
    EvidenceObservation,
    EvidenceProfileItem,
    EvidenceServiceError,
    EvidenceStatus,
    RepositoryEvidenceService,
    SaveScenarioVersion,
    StageRequirement,
    completeness_verdict_from_payload,
    completeness_verdict_to_payload,
    evaluate_completeness,
)
from netverify.storage import ProjectRecord, SqliteRepository, new_uuid7


def _hash(marker: str) -> str:
    return hashlib.sha256(marker.encode()).hexdigest()


def _profile() -> EvidenceCompletenessProfile:
    return EvidenceCompletenessProfile(
        profile_id="PROFILE.EVIDENCE.COMPLETENESS.LOCAL.V1",
        items=(
            EvidenceProfileItem(
                evidence_id="runtime-clock",
                kind=EvidenceKind.CLOCK,
                requirement=StageRequirement.REQUIRED,
            ),
            EvidenceProfileItem(
                evidence_id="generator-counter",
                kind=EvidenceKind.COUNTER,
                requirement=StageRequirement.NOT_APPLICABLE,
                not_applicable_reason=CompletenessReason(
                    code="CLIENT_HAS_NO_GENERATOR",
                    message="this client-only profile has no generator stage",
                ),
            ),
            EvidenceProfileItem(
                evidence_id="receive-counter",
                kind=EvidenceKind.COUNTER,
                requirement=StageRequirement.REQUIRED,
            ),
            EvidenceProfileItem(
                evidence_id="diagnostic-pcap",
                kind=EvidenceKind.EVIDENCE,
                requirement=StageRequirement.OPTIONAL,
            ),
            EvidenceProfileItem(
                evidence_id="raw-transcript",
                kind=EvidenceKind.RAW_LINKAGE,
                requirement=StageRequirement.REQUIRED,
            ),
            EvidenceProfileItem(
                evidence_id="primary-segment",
                kind=EvidenceKind.SEGMENT_HASH,
                requirement=StageRequirement.REQUIRED,
            ),
        ),
    )


def _known(item: EvidenceProfileItem) -> EvidenceObservation:
    return EvidenceObservation(
        evidence_id=item.evidence_id,
        kind=item.kind,
        status=EvidenceStatus.KNOWN,
        evidence_sha256=_hash(f"{item.kind.value}:{item.evidence_id}"),
        reason=None,
    )


def _known_observations(*, include_optional: bool = True) -> tuple[EvidenceObservation, ...]:
    observations = []
    for item in _profile().items:
        if item.requirement is StageRequirement.NOT_APPLICABLE:
            continue
        if item.requirement is StageRequirement.OPTIONAL and not include_optional:
            continue
        observations.append(_known(item))
    return tuple(observations)


class EvidenceCompletenessTests(unittest.TestCase):
    def test_required_counter_clock_raw_and_segment_each_block_pass(self) -> None:
        profile = _profile()
        required = tuple(
            item for item in profile.items if item.requirement is StageRequirement.REQUIRED
        )
        all_known = _known_observations()
        passed = evaluate_completeness(profile, all_known, base_state=RunState.PASSED)

        self.assertEqual(passed.final_state, RunState.PASSED)
        self.assertTrue(passed.required_complete)
        self.assertEqual(passed.required_total, 4)
        self.assertEqual(passed.required_known, 4)
        self.assertEqual(passed.required_unknown, 0)

        for missing in required:
            observations = tuple(
                observation
                for observation in all_known
                if (observation.kind, observation.evidence_id)
                != (missing.kind, missing.evidence_id)
            )
            with self.subTest(missing=missing.evidence_id):
                verdict = evaluate_completeness(profile, observations, base_state=RunState.PASSED)
                blocked = next(
                    entry
                    for entry in verdict.entries
                    if (entry.kind, entry.evidence_id) == (missing.kind, missing.evidence_id)
                )
                self.assertEqual(verdict.final_state, RunState.INCONCLUSIVE)
                self.assertFalse(verdict.required_complete)
                self.assertEqual(verdict.required_unknown, 1)
                self.assertEqual(blocked.status, EvidenceStatus.UNKNOWN)
                self.assertEqual(blocked.impact, CompletenessImpact.BLOCKER)
                self.assertEqual(blocked.reason.code, "EVIDENCE_MISSING")

                unknown = EvidenceObservation(
                    evidence_id=missing.evidence_id,
                    kind=missing.kind,
                    status=EvidenceStatus.UNKNOWN,
                    evidence_sha256=None,
                    reason=CompletenessReason(
                        code="PROVIDER_UNAVAILABLE",
                        message="the required provider could not produce evidence",
                    ),
                )
                explicit_unknown = evaluate_completeness(
                    profile,
                    (*observations, unknown),
                    base_state=RunState.PASSED,
                )
                self.assertEqual(explicit_unknown.final_state, RunState.INCONCLUSIVE)
                self.assertEqual(explicit_unknown.required_unknown, 1)

    def test_optional_unknown_warns_and_not_applicable_is_excluded(self) -> None:
        profile = _profile()
        verdict = evaluate_completeness(
            profile,
            _known_observations(include_optional=False),
            base_state=RunState.PASSED,
        )

        self.assertEqual(verdict.final_state, RunState.PASSED)
        self.assertTrue(verdict.required_complete)
        self.assertEqual(verdict.optional_unknown, 1)
        self.assertEqual(verdict.not_applicable_total, 1)
        optional = next(
            entry for entry in verdict.entries if entry.requirement is StageRequirement.OPTIONAL
        )
        excluded = next(
            entry
            for entry in verdict.entries
            if entry.requirement is StageRequirement.NOT_APPLICABLE
        )
        self.assertEqual(optional.impact, CompletenessImpact.WARNING)
        self.assertEqual(optional.reason.code, "EVIDENCE_MISSING")
        self.assertEqual(excluded.status, EvidenceStatus.NOT_APPLICABLE)
        self.assertEqual(excluded.impact, CompletenessImpact.EXCLUDED)
        self.assertNotIn(
            excluded, tuple(entry for entry in verdict.entries if entry.impact == "blocker")
        )

    def test_non_pass_terminal_state_is_never_upgraded_or_reclassified(self) -> None:
        profile = _profile()
        for base_state in (
            RunState.FAILED,
            RunState.INCONCLUSIVE,
            RunState.ERROR,
            RunState.CANCELLED,
            RunState.ABORTED,
            RunState.ABORTED_ENGINE_CRASH,
        ):
            with self.subTest(base_state=base_state):
                verdict = evaluate_completeness(profile, (), base_state=base_state)
                self.assertEqual(verdict.final_state, base_state)
                self.assertFalse(verdict.required_complete)

    def test_payload_round_trip_and_verdict_mutations_fail_closed(self) -> None:
        verdict = evaluate_completeness(
            _profile(), _known_observations(), base_state=RunState.PASSED
        )
        payload = completeness_verdict_to_payload(verdict)
        self.assertEqual(completeness_verdict_from_payload(payload), verdict)

        mutations = []
        for key in tuple(payload):
            mutation = copy.deepcopy(payload)
            del mutation[key]
            mutations.append((f"root:{key}", mutation))
        for key in tuple(payload["counts"]):
            mutation = copy.deepcopy(payload)
            mutation["counts"][key] += 1
            mutations.append((f"count:{key}", mutation))
        for key in tuple(payload["entries"][0]):
            mutation = copy.deepcopy(payload)
            del mutation["entries"][0][key]
            mutations.append((f"entry:{key}", mutation))
        mutation = copy.deepcopy(payload)
        mutation["profile"]["items"][0]["evidence_id"] = "altered-clock"
        mutations.append(("profile-hash", mutation))
        mutation = copy.deepcopy(payload)
        mutation["final_state"] = "INCONCLUSIVE"
        mutations.append(("false-downgrade", mutation))

        for label, mutation in mutations:
            with self.subTest(mutation=label):
                with self.assertRaises((CompletenessError, TypeError)):
                    completeness_verdict_from_payload(mutation)

    def test_runtime_not_applicable_cannot_escape_required_or_optional_policy(self) -> None:
        profile = _profile()
        required = next(
            item for item in profile.items if item.requirement is StageRequirement.REQUIRED
        )
        observation = EvidenceObservation(
            evidence_id=required.evidence_id,
            kind=required.kind,
            status=EvidenceStatus.NOT_APPLICABLE,
            evidence_sha256=None,
            reason=CompletenessReason(
                code="RUNTIME_ESCAPE",
                message="attempt to bypass a required profile item",
            ),
        )
        with self.assertRaises(CompletenessError) as rejected:
            evaluate_completeness(profile, (observation,), base_state=RunState.PASSED)
        self.assertEqual(rejected.exception.code, "COMPLETENESS_STATUS_INVALID")

    def test_manifest_persists_inconclusive_verdict_and_rejects_pass_mismatch(self) -> None:
        with TemporaryDirectory() as directory:
            database_path = Path(directory) / "completeness.sqlite3"
            repository = SqliteRepository(database_path)
            sequence = 0

            def next_id() -> str:
                nonlocal sequence
                sequence += 1
                return new_uuid7(unix_ms=1_729_000_000_000 + sequence, random_bits=sequence)

            project_id = next_id()
            repository.add_project(
                ProjectRecord(
                    id=project_id,
                    name="completeness",
                    owner="operator",
                    timezone="UTC",
                )
            )
            runs = RepositoryRunStateService(repository, id_factory=next_id)
            evidence = RepositoryEvidenceService(repository, repository, id_factory=next_id)
            scenario = evidence.save_scenario_version(
                SaveScenarioVersion(
                    project_id=project_id,
                    scenario_id=next_id(),
                    schema_version="1.0",
                    canonical_yaml='schema_version: "1.0"\nid: completeness-fixture\n',
                    created_by="operator",
                )
            )

            incomplete = evaluate_completeness(_profile(), (), base_state=RunState.PASSED)
            run = self._terminal_run(runs, project_id, scenario.id, RunState.INCONCLUSIVE, next_id)
            committed = evidence.commit_run_evidence(
                CommitRunEvidence(
                    run_id=run.id,
                    test_case_id="CASE-EVIDENCE-COMPLETENESS-VERDICT",
                    parameter_hash=_hash("inconclusive-parameters"),
                    inventory_snapshot={"project_id": project_id},
                    actor="operator",
                    idempotency_key="commit-inconclusive",
                    completeness_verdict=incomplete,
                )
            )
            payload = json.loads(committed.manifest.manifest_json)
            self.assertEqual(payload["completeness"]["completeness_verdict"], "known")
            self.assertEqual(payload["completeness_verdict"]["final_state"], "INCONCLUSIVE")
            self.assertTrue(evidence.verify_manifest(run.id).valid)

            passed_run = self._terminal_run(runs, project_id, scenario.id, RunState.PASSED, next_id)
            with self.assertRaisesRegex(EvidenceServiceError, "completeness verdict") as mismatch:
                evidence.commit_run_evidence(
                    CommitRunEvidence(
                        run_id=passed_run.id,
                        test_case_id="CASE-EVIDENCE-COMPLETENESS-MISMATCH",
                        parameter_hash=_hash("passed-parameters"),
                        inventory_snapshot={"project_id": project_id},
                        actor="operator",
                        idempotency_key="reject-false-pass",
                        completeness_verdict=incomplete,
                    )
                )
            self.assertEqual(mismatch.exception.code, "RUN_COMPLETENESS_VERDICT_MISMATCH")

            repository.close()
            reopened = SqliteRepository(database_path)
            reopened_evidence = RepositoryEvidenceService(reopened, reopened)
            self.assertEqual(reopened_evidence.get_manifest(run.id), committed.manifest)
            self.assertTrue(reopened_evidence.verify_manifest(run.id).valid)
            reopened.close()

    @staticmethod
    def _terminal_run(runs, project_id, scenario_version_id, final_state, id_factory):
        run = runs.create_run(
            CreateRun(
                project_id=project_id,
                scenario_version_id=scenario_version_id,
                seed=41,
            )
        )
        run = runs.transition_run(
            TransitionRun(
                run_id=run.id,
                expected_state=RunState.QUEUED,
                expected_state_version=0,
                next_state=RunState.PREFLIGHT,
                idempotency_key=f"preflight-{id_factory()}",
                reason_code="DEQUEUED",
            )
        ).run
        run = runs.transition_run(
            TransitionRun(
                run_id=run.id,
                expected_state=RunState.PREFLIGHT,
                expected_state_version=1,
                next_state=RunState.RUNNING,
                idempotency_key=f"running-{id_factory()}",
                reason_code="PREFLIGHT_PASSED",
            )
        ).run
        return runs.transition_run(
            TransitionRun(
                run_id=run.id,
                expected_state=RunState.RUNNING,
                expected_state_version=2,
                next_state=final_state,
                idempotency_key=f"terminal-{id_factory()}",
                reason_code="COMPLETENESS_EVALUATED",
                cleanup_status="SUCCEEDED",
            )
        ).run


if __name__ == "__main__":
    unittest.main()
