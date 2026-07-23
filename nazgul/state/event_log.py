"""Append-only audit log (SQLite, single writer) — plan 0.3 / INV-5, INV-6.

The EventLog is the permanent, authoritative record of external side effects.
The graph checkpointer may control continuation, but this log — never the
checkpointer — decides *whether a tool actually ran*.

Execution ordering (INV-6):
    1. append tool_execution_started(idempotency_key)   # log first
    2. run
    3. append tool_execution_completed
    4. checkpoint graph state
On resume, reconstruct execution status from this log.

Idempotency (INV-5): a started-without-completed record is UNKNOWN, not
"safe to retry" — it demands reconciliation before any re-run, so a
state-changing action can never be blindly executed twice.

This is local file I/O only — no network.
"""

from __future__ import annotations

import json
import sqlite3
import time
from dataclasses import dataclass
from enum import Enum
from typing import Any


class EventKind(str, Enum):
    OPERATION_STARTED = "operation_started"
    SCOPE_SET = "scope_set"
    ACTION_PROPOSED = "action_proposed"
    APPROVAL_PENDING = "approval_pending"
    APPROVAL_GRANTED = "approval_granted"
    APPROVAL_DENIED = "approval_denied"
    TOOL_EXECUTION_STARTED = "tool_execution_started"
    TOOL_EXECUTION_COMPLETED = "tool_execution_completed"
    TOOL_EXECUTION_FAILED = "tool_execution_failed"
    EVIDENCE = "evidence"
    FINDING_UPSERT = "finding_upsert"
    STATE_TRANSITION = "state_transition"
    EMERGENCY_STOP = "emergency_stop"
    CLEANUP = "cleanup"


class ExecStatus(str, Enum):
    NONE = "none"            # never started
    RUNNING = "running"      # started, no terminal event -> UNKNOWN, reconcile
    COMPLETED = "completed"
    FAILED = "failed"


_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    operation_id TEXT NOT NULL,
    ts REAL NOT NULL,
    kind TEXT NOT NULL,
    action_id TEXT,
    idempotency_key TEXT,
    payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_op ON events(operation_id, seq);
CREATE INDEX IF NOT EXISTS events_idem ON events(idempotency_key);
"""


@dataclass(frozen=True)
class Event:
    seq: int
    operation_id: str
    ts: float
    kind: EventKind
    action_id: str | None
    idempotency_key: str | None
    payload: dict[str, Any]


class EventLog:
    """Single-writer append-only log. One connection = one writer."""

    def __init__(self, path: str):
        self._conn = sqlite3.connect(str(path))
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    def append(
        self,
        operation_id: str,
        kind: EventKind,
        payload: dict[str, Any] | None = None,
        *,
        action_id: str | None = None,
        idempotency_key: str | None = None,
    ) -> int:
        cur = self._conn.execute(
            "INSERT INTO events(operation_id, ts, kind, action_id, idempotency_key, payload) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                operation_id, time.time(), kind.value, action_id, idempotency_key,
                json.dumps(payload or {}, default=str),
            ),
        )
        self._conn.commit()
        return int(cur.lastrowid)

    def events(self, operation_id: str) -> list[Event]:
        rows = self._conn.execute(
            "SELECT seq, operation_id, ts, kind, action_id, idempotency_key, payload "
            "FROM events WHERE operation_id = ? ORDER BY seq",
            (operation_id,),
        ).fetchall()
        return [
            Event(r[0], r[1], r[2], EventKind(r[3]), r[4], r[5], json.loads(r[6]))
            for r in rows
        ]

    def execution_status(self, idempotency_key: str) -> tuple[ExecStatus, dict[str, Any] | None]:
        """Reconstruct execution status from the log (INV-6, authoritative)."""
        rows = self._conn.execute(
            "SELECT kind, payload FROM events WHERE idempotency_key = ? ORDER BY seq",
            (idempotency_key,),
        ).fetchall()
        started = False
        for kind, payload in rows:
            k = EventKind(kind)
            if k is EventKind.TOOL_EXECUTION_STARTED:
                started = True
            elif k is EventKind.TOOL_EXECUTION_COMPLETED:
                return ExecStatus.COMPLETED, json.loads(payload)
            elif k is EventKind.TOOL_EXECUTION_FAILED:
                return ExecStatus.FAILED, json.loads(payload)
        return (ExecStatus.RUNNING if started else ExecStatus.NONE), None

    def emergency_stopped(self, operation_id: str) -> bool:
        row = self._conn.execute(
            "SELECT 1 FROM events WHERE operation_id = ? AND kind = ? LIMIT 1",
            (operation_id, EventKind.EMERGENCY_STOP.value),
        ).fetchone()
        return row is not None

    def close(self) -> None:
        self._conn.close()


class DuplicateExecution(RuntimeError):
    """A completed idempotency_key was asked to execute again."""


class ReconciliationRequired(RuntimeError):
    """A started-without-completed action must be reconciled before retry (INV-5)."""


def guard_execution(log: EventLog, idempotency_key: str) -> dict[str, Any] | None:
    """Idempotency gate used by the executor before starting work.

    Returns the existing result if already completed (caller reuses it, does
    NOT re-run). Raises ReconciliationRequired if a prior attempt is in an
    unknown (started, not completed) state. Returns None when safe to start.
    """
    status, result = log.execution_status(idempotency_key)
    if status is ExecStatus.COMPLETED:
        return result
    if status is ExecStatus.RUNNING:
        raise ReconciliationRequired(
            f"idempotency_key {idempotency_key} started without completion — reconcile before retry"
        )
    return None
