"""Durable independent rollback watchdog for candidate regular commits.

The engine-facing API accepts references and hashes, never OOB credentials.
Rollback payloads are AES-256-GCM encrypted before they are retained by the
watchdog journal.  A caller must supply the data key from the watchdog service
vault; the key is never written to this database.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import sqlite3
from collections.abc import Callable
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from netverify.security import (
    ArtifactAad,
    ArtifactClassification,
    EncryptedArtifact,
    NonceReservation,
    decrypt_secret_artifact,
    encrypt_secret_artifact,
)

_SHA256 = frozenset("0123456789abcdef")


def _canonical(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode()


def _hash(value: object) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _valid_hash(value: str) -> bool:
    return len(value) == 64 and set(value) <= _SHA256


def _aware(value: datetime) -> bool:
    return value.tzinfo is not None and value.utcoffset() is not None


class WatchdogState(str, Enum):
    DISARMED = "DISARMED"
    ARMING = "ARMING"
    ARMED = "ARMED"
    REJECTED = "REJECTED"
    HEARTBEATING = "HEARTBEATING"
    CONFIRMED = "CONFIRMED"
    EXPIRED = "EXPIRED"
    ROLLING_BACK = "ROLLING_BACK"
    ROLLED_BACK = "ROLLED_BACK"
    ROLLBACK_FAILED = "ROLLBACK_FAILED"


@dataclass(frozen=True, slots=True)
class WatchdogFailureDomains:
    engine_host: str
    watchdog_host: str
    engine_service: str
    watchdog_service: str
    engine_workspace: str
    watchdog_workspace: str
    engine_power_domain: str
    watchdog_power_domain: str
    engine_management_network: str
    watchdog_oob_network: str

    @property
    def independent(self) -> bool:
        pairs = (
            (self.engine_host, self.watchdog_host),
            (self.engine_service, self.watchdog_service),
            (self.engine_workspace, self.watchdog_workspace),
            (self.engine_power_domain, self.watchdog_power_domain),
            (self.engine_management_network, self.watchdog_oob_network),
        )
        return all(left.strip() and right.strip() and left != right for left, right in pairs)


@dataclass(frozen=True, slots=True)
class WatchdogRollbackStep:
    step_id: str
    exact_netconf_rpc: str
    expected_pre_hash: str
    expected_post_hash: str
    convergence_timeout_seconds: int = 30

    def __post_init__(self) -> None:
        if not self.step_id.strip() or not self.exact_netconf_rpc.strip().startswith("<rpc"):
            raise ValueError("rollback steps require an id and an exact NETCONF <rpc> payload")
        if not _valid_hash(self.expected_pre_hash) or not _valid_hash(self.expected_post_hash):
            raise ValueError("rollback step hashes must be lowercase SHA-256 digests")
        if (
            isinstance(self.convergence_timeout_seconds, bool)
            or self.convergence_timeout_seconds < 1
        ):
            raise ValueError("rollback convergence timeout must be positive")


@dataclass(frozen=True, slots=True)
class WatchdogRollbackPlan:
    schema_version: str
    fixture_hash: str
    steps: tuple[WatchdogRollbackStep, ...]

    def __post_init__(self) -> None:
        if self.schema_version != "netverify-watchdog-rollback/v1":
            raise ValueError("unsupported watchdog rollback schema")
        if not _valid_hash(self.fixture_hash) or not self.steps:
            raise ValueError("rollback plan requires a fixture hash and at least one step")
        if len({step.step_id for step in self.steps}) != len(self.steps):
            raise ValueError("rollback step ids must be unique")

    @property
    def plan_hash(self) -> str:
        return _hash(asdict(self))


@dataclass(frozen=True, slots=True)
class WatchdogLease:
    wall_deadline: datetime
    monotonic_epoch: str
    hard_deadline: float
    first_heartbeat_deadline: float
    heartbeat_interval_seconds: float
    grace_seconds: float
    max_misses: int
    max_clock_skew_seconds: float = 5.0
    retry_count: int = 3
    retry_backoff_seconds: float = 1.0

    def __post_init__(self) -> None:
        if not _aware(self.wall_deadline) or not self.monotonic_epoch.strip():
            raise ValueError("watchdog lease requires aware wall time and monotonic epoch")
        numbers = (
            self.hard_deadline,
            self.first_heartbeat_deadline,
            self.heartbeat_interval_seconds,
            self.grace_seconds,
            self.max_clock_skew_seconds,
            self.retry_backoff_seconds,
        )
        if any(
            isinstance(value, bool) or not isinstance(value, int | float) or value <= 0
            for value in numbers
        ):
            raise ValueError("watchdog lease durations and deadlines must be positive")
        if (
            self.first_heartbeat_deadline > self.hard_deadline
            or self.max_misses < 1
            or self.retry_count < 1
        ):
            raise ValueError("watchdog heartbeat lease is invalid")


@dataclass(frozen=True, slots=True)
class WatchdogArmRecord:
    arm_id: str
    run_id: str
    action_id: str
    nonce: str
    target_device_id: str
    vendor: str
    product: str
    release: str
    oob_endpoint: str
    oob_credential_ref: str
    server_pin: str
    before_snapshot_hash: str
    before_reachability_hash: str
    rollback_plan: WatchdogRollbackPlan
    policy_version: str
    policy_hash: str
    approval_hash: str
    confirm_nonce_hash: str
    approver: str
    approval_expires_at: datetime
    engine_certificate_fingerprint: str
    watchdog_certificate_fingerprint: str
    engine_clock_hash: str
    watchdog_clock_hash: str
    failure_domains: WatchdogFailureDomains
    lease: WatchdogLease
    watchdog_binary_hash: str
    watchdog_sbom_hash: str

    def __post_init__(self) -> None:
        required = (
            self.arm_id,
            self.run_id,
            self.action_id,
            self.nonce,
            self.target_device_id,
            self.vendor,
            self.product,
            self.release,
            self.oob_endpoint,
            self.oob_credential_ref,
            self.server_pin,
            self.policy_version,
            self.approver,
            self.engine_certificate_fingerprint,
            self.watchdog_certificate_fingerprint,
        )
        if any(not value.strip() for value in required):
            raise ValueError(
                "watchdog arm identity, target, authority, and pin fields are required"
            )
        hashes = (
            self.before_snapshot_hash,
            self.before_reachability_hash,
            self.policy_hash,
            self.approval_hash,
            self.confirm_nonce_hash,
            self.engine_clock_hash,
            self.watchdog_clock_hash,
            self.watchdog_binary_hash,
            self.watchdog_sbom_hash,
        )
        if not all(_valid_hash(value) for value in hashes):
            raise ValueError("watchdog evidence bindings must be lowercase SHA-256 digests")
        if not _aware(self.approval_expires_at):
            raise ValueError("watchdog approval expiry must include a timezone")

    @property
    def record_hash(self) -> str:
        return _hash(_arm_public_dict(self))


@dataclass(frozen=True, slots=True)
class WatchdogReceipt:
    arm_id: str
    action_id: str
    state: WatchdogState
    event: str
    record_hash: str
    sequence: int
    issued_at: datetime
    watchdog_certificate_fingerprint: str
    signature_b64: str

    def signed_payload(self) -> bytes:
        return _canonical(
            {
                "action_id": self.action_id,
                "arm_id": self.arm_id,
                "event": self.event,
                "issued_at": self.issued_at.isoformat(),
                "record_hash": self.record_hash,
                "sequence": self.sequence,
                "state": self.state.value,
                "watchdog_certificate_fingerprint": self.watchdog_certificate_fingerprint,
            }
        )


class WatchdogOobAdapter(Protocol):
    """Local watchdog adapter; implementations resolve credentials by ref."""

    def verify_arm(self, record: WatchdogArmRecord) -> tuple[bool, str]: ...
    def current_snapshot_hash(self, record: WatchdogArmRecord) -> str: ...
    def verify_postcheck(self, record: WatchdogArmRecord, evidence_hash: str) -> bool: ...
    def apply_rollback_step(self, record: WatchdogArmRecord, step: WatchdogRollbackStep) -> str: ...


class WatchdogRejected(RuntimeError):
    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def _arm_public_dict(record: WatchdogArmRecord) -> dict[str, object]:
    value = asdict(record)
    value.pop("rollback_plan")
    value["rollback_plan_hash"] = record.rollback_plan.plan_hash
    value["approval_expires_at"] = record.approval_expires_at.isoformat()
    value["lease"]["wall_deadline"] = record.lease.wall_deadline.isoformat()  # type: ignore[index]
    return value


class SqliteRecoveryWatchdog:
    """Synchronous durable watchdog core intended to run in a separate service."""

    def __init__(
        self,
        path: Path,
        *,
        adapter: WatchdogOobAdapter,
        signing_key: Ed25519PrivateKey,
        data_key: bytes,
        key_reference: str,
        certificate_fingerprint: str,
        clock: Callable[[], datetime] | None = None,
        monotonic: Callable[[], float] | None = None,
        monotonic_epoch: str = "boot-local",
    ) -> None:
        if len(data_key) != 32 or not key_reference.strip() or not certificate_fingerprint.strip():
            raise ValueError(
                "watchdog requires a vault data key, key reference, and certificate pin"
            )
        self._adapter = adapter
        self._signing_key = signing_key
        self._data_key = bytes(data_key)
        self._key_reference = key_reference
        self.certificate_fingerprint = certificate_fingerprint
        self._clock = clock or (lambda: datetime.now(UTC))
        import time

        self._monotonic = monotonic or time.monotonic
        self._monotonic_epoch = monotonic_epoch
        self._db = sqlite3.connect(path)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=FULL")
        self._db.executescript(
            """
            CREATE TABLE IF NOT EXISTS arms(
              arm_id TEXT PRIMARY KEY, action_id TEXT NOT NULL, nonce TEXT NOT NULL UNIQUE,
              state TEXT NOT NULL, record_json TEXT NOT NULL, record_hash TEXT NOT NULL,
              encrypted_plan_json TEXT, heartbeat_sequence INTEGER NOT NULL DEFAULT 0,
              next_heartbeat_deadline REAL NOT NULL, hard_deadline REAL NOT NULL,
              monotonic_epoch TEXT NOT NULL, receipt_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS transitions(
              transition_id INTEGER PRIMARY KEY AUTOINCREMENT, arm_id TEXT NOT NULL,
              from_state TEXT NOT NULL, to_state TEXT NOT NULL, reason TEXT NOT NULL,
              occurred_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS nonce_reservations(
              reservation_id TEXT PRIMARY KEY, nonce BLOB NOT NULL UNIQUE, arm_id TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS rollback_steps(
              arm_id TEXT NOT NULL, step_id TEXT NOT NULL, state TEXT NOT NULL,
              observed_hash TEXT, PRIMARY KEY(arm_id, step_id)
            );
            CREATE TABLE IF NOT EXISTS signed_audit_receipts(
              arm_id TEXT NOT NULL, sequence INTEGER NOT NULL, receipt_json TEXT NOT NULL,
              PRIMARY KEY(arm_id, sequence)
            );
            """
        )
        self._db.commit()

    @property
    def public_key_b64(self) -> str:
        raw = self._signing_key.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        return base64.b64encode(raw).decode("ascii")

    def close(self) -> None:
        self._db.close()

    def state(self, arm_id: str) -> WatchdogState:
        row = self._row(arm_id)
        return WatchdogState(row["state"])

    def arm(
        self, record: WatchdogArmRecord, *, engine_certificate_fingerprint: str
    ) -> WatchdogReceipt:
        public = _arm_public_dict(record)
        initial = self._sign(self._unsigned_receipt(record, WatchdogState.ARMING, "ARMING", 1))
        try:
            with self._db:
                self._db.execute(
                    "INSERT INTO arms VALUES(?,?,?,?,?,?,NULL,0,?,?,?,?)",
                    (
                        record.arm_id,
                        record.action_id,
                        record.nonce,
                        WatchdogState.ARMING.value,
                        _canonical(public).decode(),
                        record.record_hash,
                        record.lease.first_heartbeat_deadline,
                        record.lease.hard_deadline,
                        record.lease.monotonic_epoch,
                        self._receipt_json(initial),
                    ),
                )
                self._transition(
                    record.arm_id, WatchdogState.DISARMED, WatchdogState.ARMING, "arm-request"
                )
                self._store_receipt(initial)
        except sqlite3.IntegrityError as exc:
            raise WatchdogRejected("WATCHDOG_REPLAY_REJECTED") from exc

        try:
            if engine_certificate_fingerprint != record.engine_certificate_fingerprint:
                raise WatchdogRejected("WATCHDOG_ENGINE_CERTIFICATE_MISMATCH")
            if record.watchdog_certificate_fingerprint != self.certificate_fingerprint:
                raise WatchdogRejected("WATCHDOG_CERTIFICATE_MISMATCH")
            if not record.failure_domains.independent:
                raise WatchdogRejected("WATCHDOG_FAILURE_DOMAIN_NOT_INDEPENDENT")
            now = self._clock()
            if (
                not _aware(now)
                or record.approval_expires_at <= now
                or record.lease.wall_deadline <= now
            ):
                raise WatchdogRejected("WATCHDOG_AUTHORITY_EXPIRED")
            if record.lease.monotonic_epoch != self._monotonic_epoch:
                raise WatchdogRejected("WATCHDOG_MONOTONIC_EPOCH_MISMATCH")
            verified, evidence_hash = self._adapter.verify_arm(record)
            if not verified or not _valid_hash(evidence_hash):
                raise WatchdogRejected("WATCHDOG_OOB_PREFLIGHT_REJECTED")
            if self._adapter.current_snapshot_hash(record) != record.before_snapshot_hash:
                raise WatchdogRejected("WATCHDOG_BEFORE_STATE_MISMATCH")
            envelope = self._encrypt_plan(record)
            receipt = self._sign(self._unsigned_receipt(record, WatchdogState.ARMED, "ARMED", 2))
            with self._db:
                self._cas_state(
                    record.arm_id, {WatchdogState.ARMING}, WatchdogState.ARMED, "preflight-passed"
                )
                self._db.execute(
                    "UPDATE arms SET encrypted_plan_json=?, receipt_json=? WHERE arm_id=?",
                    (envelope.to_json_bytes().decode(), self._receipt_json(receipt), record.arm_id),
                )
                self._store_receipt(receipt)
            return receipt
        except Exception as exc:
            if self.state(record.arm_id) is WatchdogState.ARMING:
                rejected = self._sign(
                    self._unsigned_receipt(record, WatchdogState.REJECTED, "REJECTED", 2)
                )
                with self._db:
                    self._cas_state(
                        record.arm_id, {WatchdogState.ARMING}, WatchdogState.REJECTED, str(exc)
                    )
                    self._db.execute(
                        "UPDATE arms SET receipt_json=? WHERE arm_id=?",
                        (self._receipt_json(rejected), record.arm_id),
                    )
                    self._store_receipt(rejected)
            if isinstance(exc, WatchdogRejected):
                raise
            raise WatchdogRejected("WATCHDOG_ARMING_FAILED") from exc

    def heartbeat(
        self,
        arm_id: str,
        *,
        sequence: int,
        action_phase: str,
        engine_certificate_fingerprint: str,
    ) -> WatchdogReceipt:
        record = self._load_record(arm_id)
        self._verify_engine(record, engine_certificate_fingerprint)
        row = self._row(arm_id)
        now = self._monotonic()
        if now >= min(float(row["next_heartbeat_deadline"]), float(row["hard_deadline"])):
            raise WatchdogRejected("WATCHDOG_HEARTBEAT_DEADLINE_EXPIRED")
        if sequence != int(row["heartbeat_sequence"]) + 1 or not action_phase.strip():
            raise WatchdogRejected("WATCHDOG_HEARTBEAT_SEQUENCE_INVALID")
        state = WatchdogState(row["state"])
        if state not in {WatchdogState.ARMED, WatchdogState.HEARTBEATING}:
            raise WatchdogRejected("WATCHDOG_NOT_ARMED")
        next_deadline = min(
            float(row["hard_deadline"]),
            now
            + (record.lease.heartbeat_interval_seconds * record.lease.max_misses)
            + record.lease.grace_seconds,
        )
        receipt = self._sign(
            self._unsigned_receipt(
                record, WatchdogState.HEARTBEATING, f"HEARTBEAT:{action_phase}", sequence + 2
            )
        )
        with self._db:
            self._cas_state(arm_id, {state}, WatchdogState.HEARTBEATING, action_phase)
            self._db.execute(
                "UPDATE arms SET heartbeat_sequence=?, next_heartbeat_deadline=?, "
                "receipt_json=? WHERE arm_id=?",
                (sequence, next_deadline, self._receipt_json(receipt), arm_id),
            )
            self._store_receipt(receipt)
        return receipt

    def confirm(
        self,
        arm_id: str,
        *,
        postcheck_hash: str,
        confirm_nonce: str,
        engine_certificate_fingerprint: str,
    ) -> WatchdogReceipt:
        if (
            not _valid_hash(postcheck_hash)
            or not confirm_nonce.strip()
            or hashlib.sha256(confirm_nonce.encode()).hexdigest()
            != self._load_record(arm_id).confirm_nonce_hash
        ):
            raise WatchdogRejected("WATCHDOG_CONFIRM_EVIDENCE_INVALID")
        record = self._load_record(arm_id)
        self._verify_engine(record, engine_certificate_fingerprint)
        row = self._row(arm_id)
        now = self._monotonic()
        if now >= min(float(row["next_heartbeat_deadline"]), float(row["hard_deadline"])):
            raise WatchdogRejected("WATCHDOG_CONFIRM_DEADLINE_EXPIRED")
        state = WatchdogState(row["state"])
        if state not in {WatchdogState.ARMED, WatchdogState.HEARTBEATING}:
            raise WatchdogRejected("WATCHDOG_CONFIRM_STATE_INVALID")
        if not self._adapter.verify_postcheck(record, postcheck_hash):
            raise WatchdogRejected("WATCHDOG_CONFIRM_POSTCHECK_REJECTED")
        receipt = self._sign(
            self._unsigned_receipt(
                record,
                WatchdogState.DISARMED,
                f"CONFIRMED:{confirm_nonce}",
                int(row["heartbeat_sequence"]) + 3,
            )
        )
        with self._db:
            self._cas_state(arm_id, {state}, WatchdogState.CONFIRMED, "independent-postcheck")
            self._cas_state(arm_id, {WatchdogState.CONFIRMED}, WatchdogState.DISARMED, "confirmed")
            self._db.execute(
                "UPDATE arms SET receipt_json=? WHERE arm_id=?",
                (self._receipt_json(receipt), arm_id),
            )
            self._store_receipt(receipt)
        return receipt

    def expire(self, arm_id: str, *, force: bool = False) -> WatchdogReceipt:
        record = self._load_record(arm_id)
        row = self._row(arm_id)
        state = WatchdogState(row["state"])
        if state not in {
            WatchdogState.ARMED,
            WatchdogState.HEARTBEATING,
            WatchdogState.ROLLING_BACK,
        }:
            raise WatchdogRejected("WATCHDOG_EXPIRY_STATE_INVALID")
        if row["monotonic_epoch"] != self._monotonic_epoch:
            force = True
        now = self._monotonic()
        if not force and now < min(
            float(row["next_heartbeat_deadline"]), float(row["hard_deadline"])
        ):
            raise WatchdogRejected("WATCHDOG_LEASE_STILL_ACTIVE")
        if state is not WatchdogState.ROLLING_BACK:
            with self._db:
                self._cas_state(arm_id, {state}, WatchdogState.EXPIRED, "lease-expired")
                self._cas_state(
                    arm_id, {WatchdogState.EXPIRED}, WatchdogState.ROLLING_BACK, "rollback-start"
                )
        try:
            self._rollback(record)
            terminal = WatchdogState.ROLLED_BACK
            reason = "before-state-restored"
        except Exception:
            terminal = WatchdogState.ROLLBACK_FAILED
            reason = "rollback-unverified"
        receipt = self._sign(
            self._unsigned_receipt(
                record, terminal, terminal.value, int(row["heartbeat_sequence"]) + 3
            )
        )
        with self._db:
            self._cas_state(arm_id, {WatchdogState.ROLLING_BACK}, terminal, reason)
            self._db.execute(
                "UPDATE arms SET receipt_json=? WHERE arm_id=?",
                (self._receipt_json(receipt), arm_id),
            )
            self._store_receipt(receipt)
        return receipt

    def disarm_rejected(self, arm_id: str) -> WatchdogReceipt:
        """Acknowledge a rejected arm without permitting nonce reuse."""

        record = self._load_record(arm_id, require_plan=False)
        row = self._row(arm_id)
        receipt = self._sign(
            replace(
                self._unsigned_receipt(record, WatchdogState.DISARMED, "REJECTION_ACKNOWLEDGED", 3),
                record_hash=row["record_hash"],
            )
        )
        with self._db:
            self._cas_state(
                arm_id, {WatchdogState.REJECTED}, WatchdogState.DISARMED, "rejection-acknowledged"
            )
            self._db.execute(
                "UPDATE arms SET receipt_json=? WHERE arm_id=?",
                (self._receipt_json(receipt), arm_id),
            )
            self._store_receipt(receipt)
        return receipt

    def audit_feed(self, arm_id: str) -> tuple[WatchdogReceipt, ...]:
        """Return the original signed receipt sequence for immutable export."""

        rows = self._db.execute(
            "SELECT receipt_json FROM signed_audit_receipts WHERE arm_id=? ORDER BY sequence",
            (arm_id,),
        ).fetchall()
        receipts = tuple(self._parse_receipt(row["receipt_json"]) for row in rows)
        if not receipts or not all(self.verify_receipt(receipt) for receipt in receipts):
            raise WatchdogRejected("WATCHDOG_AUDIT_SIGNATURE_INVALID")
        return receipts

    def recover(self) -> tuple[WatchdogReceipt, ...]:
        receipts: list[WatchdogReceipt] = []
        rows = self._db.execute("SELECT arm_id, state FROM arms").fetchall()
        for row in rows:
            state = WatchdogState(row["state"])
            if state is WatchdogState.ARMING:
                record = self._load_record(row["arm_id"], require_plan=False)
                unsigned = replace(
                    self._unsigned_receipt(
                        record, WatchdogState.REJECTED, "RESTART_DURING_ARMING", 2
                    ),
                    record_hash=self._row(record.arm_id)["record_hash"],
                )
                receipt = self._sign(unsigned)
                with self._db:
                    self._cas_state(
                        record.arm_id,
                        {WatchdogState.ARMING},
                        WatchdogState.REJECTED,
                        "restart-during-arming",
                    )
                    self._db.execute(
                        "UPDATE arms SET receipt_json=? WHERE arm_id=?",
                        (self._receipt_json(receipt), record.arm_id),
                    )
                    self._store_receipt(receipt)
                receipts.append(receipt)
            elif state in {
                WatchdogState.ROLLING_BACK,
                WatchdogState.ARMED,
                WatchdogState.HEARTBEATING,
            }:
                receipts.append(self.expire(row["arm_id"], force=True))
        return tuple(receipts)

    def verify_receipt(self, receipt: WatchdogReceipt) -> bool:
        try:
            signature = base64.b64decode(receipt.signature_b64, validate=True)
            self._signing_key.public_key().verify(signature, receipt.signed_payload())
        except (ValueError, InvalidSignature):
            return False
        return receipt.watchdog_certificate_fingerprint == self.certificate_fingerprint

    def _rollback(self, record: WatchdogArmRecord) -> None:
        plan = record.rollback_plan
        for step in plan.steps:
            existing = self._db.execute(
                "SELECT state, observed_hash FROM rollback_steps WHERE arm_id=? AND step_id=?",
                (record.arm_id, step.step_id),
            ).fetchone()
            observed = self._adapter.current_snapshot_hash(record)
            if observed == step.expected_post_hash:
                with self._db:
                    self._db.execute(
                        "INSERT OR REPLACE INTO rollback_steps VALUES(?,?,?,?)",
                        (record.arm_id, step.step_id, "VERIFIED", observed),
                    )
                continue
            if observed != step.expected_pre_hash and not (
                existing and existing["state"] == "SENDING"
            ):
                raise WatchdogRejected("WATCHDOG_ROLLBACK_PRECONDITION_MISMATCH")
            with self._db:
                self._db.execute(
                    "INSERT OR REPLACE INTO rollback_steps VALUES(?,?,?,?)",
                    (record.arm_id, step.step_id, "SENDING", observed),
                )
            observed = self._adapter.apply_rollback_step(record, step)
            if observed != step.expected_post_hash:
                raise WatchdogRejected("WATCHDOG_ROLLBACK_POSTCONDITION_MISMATCH")
            with self._db:
                self._db.execute(
                    "UPDATE rollback_steps SET state='VERIFIED', observed_hash=? "
                    "WHERE arm_id=? AND step_id=?",
                    (observed, record.arm_id, step.step_id),
                )
        if self._adapter.current_snapshot_hash(record) != record.before_snapshot_hash:
            raise WatchdogRejected("WATCHDOG_FINAL_BEFORE_STATE_MISMATCH")

    def _encrypt_plan(self, record: WatchdogArmRecord) -> EncryptedArtifact:
        reservation = NonceReservation(secrets.token_hex(16), secrets.token_bytes(12), True)
        with self._db:
            self._db.execute(
                "INSERT INTO nonce_reservations VALUES(?,?,?)",
                (reservation.reservation_id, reservation.nonce, record.arm_id),
            )
        aad = ArtifactAad(
            project_id="netverify-watchdog",
            artifact_id=record.arm_id,
            schema_version=record.rollback_plan.schema_version,
            classification=ArtifactClassification.SECRET_BEARING,
            provenance_hash=record.record_hash,
            key_reference=self._key_reference,
        )
        return encrypt_secret_artifact(
            _canonical(asdict(record.rollback_plan)),
            data_key=self._data_key,
            aad=aad,
            nonce_reservation=reservation,
        )

    def _decrypt_plan(self, row: sqlite3.Row) -> WatchdogRollbackPlan:
        raw = json.loads(row["encrypted_plan_json"])
        envelope = EncryptedArtifact(**raw)
        public = json.loads(row["record_json"])
        aad = ArtifactAad(
            project_id="netverify-watchdog",
            artifact_id=row["arm_id"],
            schema_version="netverify-watchdog-rollback/v1",
            classification=ArtifactClassification.SECRET_BEARING,
            provenance_hash=row["record_hash"],
            key_reference=self._key_reference,
        )
        value = json.loads(decrypt_secret_artifact(envelope, data_key=self._data_key, aad=aad))
        del public
        return WatchdogRollbackPlan(
            schema_version=value["schema_version"],
            fixture_hash=value["fixture_hash"],
            steps=tuple(WatchdogRollbackStep(**step) for step in value["steps"]),
        )

    def _load_record(self, arm_id: str, *, require_plan: bool = True) -> WatchdogArmRecord:
        row = self._row(arm_id)
        value = json.loads(row["record_json"])
        lease = value.pop("lease")
        domains = value.pop("failure_domains")
        value.pop("rollback_plan_hash")
        approval_expires_at = datetime.fromisoformat(value.pop("approval_expires_at"))
        wall_deadline = datetime.fromisoformat(lease.pop("wall_deadline"))
        plan = (
            self._decrypt_plan(row)
            if require_plan and row["encrypted_plan_json"]
            else WatchdogRollbackPlan(
                "netverify-watchdog-rollback/v1",
                "0" * 64,
                (WatchdogRollbackStep("unavailable", "<rpc/>", "0" * 64, "0" * 64),),
            )
        )
        return WatchdogArmRecord(
            **value,
            approval_expires_at=approval_expires_at,
            failure_domains=WatchdogFailureDomains(**domains),
            lease=WatchdogLease(**lease, wall_deadline=wall_deadline),
            rollback_plan=plan,
        )

    def _row(self, arm_id: str) -> sqlite3.Row:
        row = self._db.execute("SELECT * FROM arms WHERE arm_id=?", (arm_id,)).fetchone()
        if row is None:
            raise WatchdogRejected("WATCHDOG_ARM_NOT_FOUND")
        return row

    def _verify_engine(self, record: WatchdogArmRecord, fingerprint: str) -> None:
        if fingerprint != record.engine_certificate_fingerprint:
            raise WatchdogRejected("WATCHDOG_ENGINE_CERTIFICATE_MISMATCH")

    def _cas_state(
        self, arm_id: str, allowed: set[WatchdogState], target: WatchdogState, reason: str
    ) -> None:
        row = self._row(arm_id)
        current = WatchdogState(row["state"])
        if current not in allowed:
            raise WatchdogRejected("WATCHDOG_STATE_TRANSITION_REJECTED")
        result = self._db.execute(
            "UPDATE arms SET state=? WHERE arm_id=? AND state=?",
            (target.value, arm_id, current.value),
        )
        if result.rowcount != 1:
            raise WatchdogRejected("WATCHDOG_STATE_CAS_FAILED")
        self._transition(arm_id, current, target, reason)

    def _transition(
        self, arm_id: str, source: WatchdogState, target: WatchdogState, reason: str
    ) -> None:
        self._db.execute(
            "INSERT INTO transitions(arm_id,from_state,to_state,reason,occurred_at) "
            "VALUES(?,?,?,?,?)",
            (arm_id, source.value, target.value, reason[:200], self._clock().isoformat()),
        )

    def _store_receipt(self, receipt: WatchdogReceipt) -> None:
        self._db.execute(
            "INSERT INTO signed_audit_receipts VALUES(?,?,?)",
            (receipt.arm_id, receipt.sequence, self._receipt_json(receipt)),
        )

    def _unsigned_receipt(
        self, record: WatchdogArmRecord, state: WatchdogState, event: str, sequence: int
    ) -> WatchdogReceipt:
        return WatchdogReceipt(
            record.arm_id,
            record.action_id,
            state,
            event,
            record.record_hash,
            sequence,
            self._clock(),
            self.certificate_fingerprint,
            "",
        )

    def _sign(self, receipt: WatchdogReceipt) -> WatchdogReceipt:
        signature = self._signing_key.sign(receipt.signed_payload())
        return WatchdogReceipt(
            receipt.arm_id,
            receipt.action_id,
            receipt.state,
            receipt.event,
            receipt.record_hash,
            receipt.sequence,
            receipt.issued_at,
            receipt.watchdog_certificate_fingerprint,
            base64.b64encode(signature).decode("ascii"),
        )

    @staticmethod
    def _receipt_json(receipt: WatchdogReceipt) -> str:
        value = asdict(receipt)
        value["state"] = receipt.state.value
        value["issued_at"] = receipt.issued_at.isoformat()
        return _canonical(value).decode()

    @staticmethod
    def _parse_receipt(value: str) -> WatchdogReceipt:
        raw = json.loads(value)
        raw["state"] = WatchdogState(raw["state"])
        raw["issued_at"] = datetime.fromisoformat(raw["issued_at"])
        return WatchdogReceipt(**raw)
