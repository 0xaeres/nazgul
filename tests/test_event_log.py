"""EventLog idempotency + reconciliation tests (INV-5, INV-6)."""

from __future__ import annotations

import pytest

from nazgul.state.event_log import (
    EventKind,
    EventLog,
    ExecStatus,
    ReconciliationRequired,
    guard_execution,
)


def test_append_and_read_ordered(tmp_path):
    log = EventLog(tmp_path / "e.db")
    log.append("op1", EventKind.OPERATION_STARTED, {"objective": "x"})
    log.append("op1", EventKind.ACTION_PROPOSED, {"a": 1}, action_id="a1", idempotency_key="k1")
    evs = log.events("op1")
    assert [e.kind for e in evs] == [EventKind.OPERATION_STARTED, EventKind.ACTION_PROPOSED]
    assert evs[1].action_id == "a1" and evs[1].payload == {"a": 1}
    log.close()


def test_status_progression(tmp_path):
    log = EventLog(tmp_path / "e.db")
    assert log.execution_status("k1")[0] is ExecStatus.NONE
    log.append("op1", EventKind.TOOL_EXECUTION_STARTED, {}, action_id="a1", idempotency_key="k1")
    assert log.execution_status("k1")[0] is ExecStatus.RUNNING  # unknown -> reconcile
    log.append("op1", EventKind.TOOL_EXECUTION_COMPLETED, {"tool_run_id": "r1"}, action_id="a1", idempotency_key="k1")
    status, result = log.execution_status("k1")
    assert status is ExecStatus.COMPLETED and result["tool_run_id"] == "r1"
    log.close()


def test_guard_reuses_completed_result(tmp_path):
    log = EventLog(tmp_path / "e.db")
    log.append("op1", EventKind.TOOL_EXECUTION_STARTED, {}, idempotency_key="k1")
    log.append("op1", EventKind.TOOL_EXECUTION_COMPLETED, {"tool_run_id": "r1"}, idempotency_key="k1")
    # INV-5: second attempt returns the existing result, never re-executes.
    assert guard_execution(log, "k1") == {"tool_run_id": "r1"}
    log.close()


def test_guard_requires_reconciliation_on_unknown(tmp_path):
    log = EventLog(tmp_path / "e.db")
    log.append("op1", EventKind.TOOL_EXECUTION_STARTED, {}, idempotency_key="k1")
    with pytest.raises(ReconciliationRequired):
        guard_execution(log, "k1")
    log.close()


def test_guard_allows_fresh(tmp_path):
    log = EventLog(tmp_path / "e.db")
    assert guard_execution(log, "k-new") is None
    log.close()


def test_emergency_stop_flag(tmp_path):
    log = EventLog(tmp_path / "e.db")
    assert not log.emergency_stopped("op1")
    log.append("op1", EventKind.EMERGENCY_STOP, {"by": "operator"})
    assert log.emergency_stopped("op1")
    log.close()
