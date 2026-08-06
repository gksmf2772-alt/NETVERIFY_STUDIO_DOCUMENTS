"""Persistent authoritative engine state and VACM policy for SNMPv3 mocks."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from dataclasses import dataclass
from pathlib import Path

from .codec import parse_oid
from .v3 import UsmEngineState


class SnmpV3AgentStateError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class SnmpVacmPolicy:
    policy_id: str
    user_name: bytes
    context_name: bytes
    read_subtrees: tuple[tuple[int, ...], ...]
    write_subtrees: tuple[tuple[int, ...], ...] = ()

    def __post_init__(self) -> None:
        if (
            not isinstance(self.policy_id, str)
            or not self.policy_id
            or self.policy_id != self.policy_id.strip()
        ):
            raise ValueError("SNMP VACM policy ID is required")
        if not isinstance(self.user_name, bytes) or not 1 <= len(self.user_name) <= 32:
            raise ValueError("SNMP VACM user name must contain 1 through 32 bytes")
        if not isinstance(self.context_name, bytes) or len(self.context_name) > 32:
            raise ValueError("SNMP VACM context name must contain at most 32 bytes")
        for label, subtrees in (
            ("read", self.read_subtrees),
            ("write", self.write_subtrees),
        ):
            if not isinstance(subtrees, tuple) or any(
                not isinstance(oid, tuple) for oid in subtrees
            ):
                raise TypeError(f"SNMP VACM {label} subtrees must be OID tuples")
            normalized = tuple(parse_oid(oid) for oid in subtrees)
            if len(set(normalized)) != len(normalized):
                raise ValueError(f"SNMP VACM {label} subtrees must be unique")
            object.__setattr__(self, f"{label}_subtrees", tuple(sorted(normalized)))
        if not self.read_subtrees:
            raise ValueError("SNMP VACM policy requires at least one read subtree")
        if any(not _covered_by(oid, self.read_subtrees) for oid in self.write_subtrees):
            raise ValueError("SNMP VACM write subtrees must be covered by the read view")

    @property
    def policy_sha256(self) -> str:
        return hashlib.sha256(self.canonical_bytes()).hexdigest()

    def canonical_bytes(self) -> bytes:
        return json.dumps(
            {
                "context_name_hex": self.context_name.hex(),
                "policy_id": self.policy_id,
                "read_subtrees": [_oid_text(oid) for oid in self.read_subtrees],
                "user_name_sha256": hashlib.sha256(self.user_name).hexdigest(),
                "write_subtrees": [_oid_text(oid) for oid in self.write_subtrees],
            },
            ensure_ascii=True,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("ascii")

    def allows_read(self, oid: tuple[int, ...]) -> bool:
        return _covered_by(parse_oid(oid), self.read_subtrees)

    def allows_write(self, oid: tuple[int, ...]) -> bool:
        return _covered_by(parse_oid(oid), self.write_subtrees)


class SqliteSnmpV3EngineStore:
    """Durable singleton engineID/boots/time with restart generation evidence."""

    def __init__(self, path: Path) -> None:
        if not isinstance(path, Path):
            raise TypeError("SNMPv3 engine store path must be pathlib.Path")
        resolved = path.resolve()
        resolved.parent.mkdir(parents=True, exist_ok=True)
        self.path = resolved
        self._connection = sqlite3.connect(resolved)
        self._connection.execute("PRAGMA journal_mode=WAL")
        self._connection.execute("PRAGMA synchronous=FULL")
        self._connection.execute(
            """
            CREATE TABLE IF NOT EXISTS snmp_v3_engine_state (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                engine_id BLOB NOT NULL,
                engine_boots INTEGER NOT NULL,
                engine_time INTEGER NOT NULL,
                generation INTEGER NOT NULL,
                CHECK (length(engine_id) BETWEEN 5 AND 32),
                CHECK (engine_boots BETWEEN 0 AND 2147483647),
                CHECK (engine_time BETWEEN 0 AND 2147483647),
                CHECK (generation >= 1)
            )
            """
        )
        self._connection.commit()
        self._lock = threading.RLock()
        self._activated = False
        self._generation = 0
        self._previous_state: UsmEngineState | None = None

    @property
    def generation(self) -> int:
        return self._generation

    @property
    def previous_state(self) -> UsmEngineState | None:
        return self._previous_state

    def activate(self, initial: UsmEngineState) -> UsmEngineState:
        if not isinstance(initial, UsmEngineState):
            raise TypeError("initial SNMPv3 engine state is required")
        with self._lock:
            if self._activated:
                raise SnmpV3AgentStateError(
                    "SNMP_V3_ENGINE_ALREADY_ACTIVE",
                    "SNMPv3 engine store is already active",
                )
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                row = self._connection.execute(
                    """
                    SELECT engine_id, engine_boots, engine_time, generation
                    FROM snmp_v3_engine_state WHERE singleton = 1
                    """
                ).fetchone()
                if row is None:
                    active = initial
                    generation = 1
                    self._connection.execute(
                        """
                        INSERT INTO snmp_v3_engine_state
                            (singleton, engine_id, engine_boots, engine_time, generation)
                        VALUES (1, ?, ?, ?, ?)
                        """,
                        (
                            active.engine_id,
                            active.engine_boots,
                            active.engine_time,
                            generation,
                        ),
                    )
                else:
                    previous = UsmEngineState(bytes(row[0]), int(row[1]), int(row[2]))
                    self._previous_state = previous
                    if previous.engine_id != initial.engine_id:
                        raise SnmpV3AgentStateError(
                            "SNMP_V3_ENGINE_ID_MISMATCH",
                            "persistent SNMPv3 engine ID does not match configuration",
                        )
                    if previous.engine_boots >= 0x7FFFFFFF:
                        raise SnmpV3AgentStateError(
                            "SNMP_V3_ENGINE_BOOTS_EXHAUSTED",
                            "persistent SNMPv3 engine boots is exhausted",
                        )
                    active = UsmEngineState(
                        previous.engine_id,
                        previous.engine_boots + 1,
                        0,
                    )
                    generation = int(row[3]) + 1
                    self._connection.execute(
                        """
                        UPDATE snmp_v3_engine_state
                        SET engine_boots = ?, engine_time = ?, generation = ?
                        WHERE singleton = 1
                        """,
                        (active.engine_boots, active.engine_time, generation),
                    )
                self._connection.commit()
            except Exception:
                self._connection.rollback()
                raise
            self._activated = True
            self._generation = generation
            return active

    def save(self, state: UsmEngineState) -> None:
        if not isinstance(state, UsmEngineState):
            raise TypeError("SNMPv3 engine state is required")
        with self._lock:
            if not self._activated:
                raise SnmpV3AgentStateError(
                    "SNMP_V3_ENGINE_NOT_ACTIVE",
                    "SNMPv3 engine store has not been activated",
                )
            cursor = self._connection.execute(
                """
                UPDATE snmp_v3_engine_state SET engine_time = ?
                WHERE singleton = 1 AND engine_id = ?
                    AND engine_boots = ? AND generation = ?
                """,
                (
                    state.engine_time,
                    state.engine_id,
                    state.engine_boots,
                    self._generation,
                ),
            )
            if cursor.rowcount != 1:
                self._connection.rollback()
                raise SnmpV3AgentStateError(
                    "SNMP_V3_ENGINE_STATE_CONFLICT",
                    "persistent SNMPv3 engine state changed unexpectedly",
                )
            self._connection.commit()

    def restart(self, state: UsmEngineState) -> UsmEngineState:
        if state.engine_boots >= 0x7FFFFFFF:
            raise SnmpV3AgentStateError(
                "SNMP_V3_ENGINE_BOOTS_EXHAUSTED",
                "SNMPv3 engine boots is exhausted",
            )
        restarted = UsmEngineState(state.engine_id, state.engine_boots + 1, 0)
        with self._lock:
            cursor = self._connection.execute(
                """
                UPDATE snmp_v3_engine_state
                SET engine_boots = ?, engine_time = ?
                WHERE singleton = 1 AND engine_id = ?
                    AND engine_boots = ? AND generation = ?
                """,
                (
                    restarted.engine_boots,
                    restarted.engine_time,
                    state.engine_id,
                    state.engine_boots,
                    self._generation,
                ),
            )
            if cursor.rowcount != 1:
                self._connection.rollback()
                raise SnmpV3AgentStateError(
                    "SNMP_V3_ENGINE_STATE_CONFLICT",
                    "persistent SNMPv3 engine state changed unexpectedly",
                )
            self._connection.commit()
        return restarted

    def close(self) -> None:
        with self._lock:
            self._connection.close()


def _covered_by(
    oid: tuple[int, ...],
    subtrees: tuple[tuple[int, ...], ...],
) -> bool:
    return any(len(oid) >= len(root) and oid[: len(root)] == root for root in subtrees)


def _oid_text(oid: tuple[int, ...]) -> str:
    return ".".join(str(arc) for arc in oid)
