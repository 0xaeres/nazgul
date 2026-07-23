"""Chain-level tests: invariants must hold THROUGH the composed chokepoint,
not just in unit isolation. This is where breaches would actually occur.
"""

from __future__ import annotations

import pytest

from nazgul.capability import CapabilityPolicy
from nazgul.executor import (
    Denial,
    SecretResolver,
    authorize_and_execute,
)
from nazgul.schemas import (
    ApprovalSnapshot,
    ApprovalStatus,
    ExecutionGrant,
    Scope,
    TargetConstraint,
    ToolAction,
    compute_action_hash,
    sign_grant,
)
from nazgul.state.event_log import EventKind, EventLog
from nazgul.tools.adapters.fake import FakeAdapter

KEY = b"execution-plane-key"


def mk_action(**kw) -> ToolAction:
    base = dict(
        action_id="a1", idempotency_key="k1", operation_id="op1", task_id="t1",
        adapter="fake", profile="http_alive_probe",
        targets=["https://app.local/"], capability_required="passive_recon",
        scope_version=3, policy_version=7,
    )
    base.update(kw)
    return ToolAction(**base)


def scope_local() -> Scope:
    return Scope(scope_revision=3, allowed=[TargetConstraint(host="app.local")])


def policy_auto() -> CapabilityPolicy:
    return CapabilityPolicy(policy_version=7, defaults={"passive_recon": True, "active_recon": True})


def mk_grant(action: ToolAction, creds: list[str] | None = None) -> ExecutionGrant:
    g = ExecutionGrant(
        action_hash=compute_action_hash(action),
        approved_profile=action.profile,
        credential_references=creds or [],
    )
    return sign_grant(g, KEY)


def mk_approval(action: ToolAction) -> ApprovalSnapshot:
    return ApprovalSnapshot(
        approval_id="ap1", action_id=action.action_id,
        action_hash=compute_action_hash(action),
        scope_revision=3, policy_revision=7, status=ApprovalStatus.APPROVED,
    )


def setup(tmp_path):
    return EventLog(tmp_path / "e.db"), {"fake": FakeAdapter()}


# --- happy path ---------------------------------------------------------------
def test_auto_action_with_grant_executes(tmp_path):
    log, adapters = setup(tmp_path)
    a = mk_action()
    r = authorize_and_execute(a, scope_local(), policy_auto(), log,
                              adapters=adapters, grant_key=KEY, grant=mk_grant(a))
    assert r.executed and r.result["tool_run_id"] == "run-1"
    assert adapters["fake"].calls == 1
    kinds = [e.kind for e in log.events("op1")]
    assert EventKind.TOOL_EXECUTION_STARTED in kinds
    assert EventKind.TOOL_EXECUTION_COMPLETED in kinds


# --- INV-1 scope firewall (also the INV-25 taint firewall for targets) --------
def test_out_of_scope_target_denied(tmp_path):
    log, adapters = setup(tmp_path)
    # An agent/target-derived string cannot widen scope: not in operator allowlist.
    a = mk_action(targets=["https://attacker-controlled.evil/"])
    r = authorize_and_execute(a, scope_local(), policy_auto(), log,
                              adapters=adapters, grant_key=KEY, grant=mk_grant(a))
    assert not r.executed and r.denial is Denial.OUT_OF_SCOPE
    assert adapters["fake"].calls == 0


# --- INV-4 prohibited ---------------------------------------------------------
def test_prohibited_blocked(tmp_path):
    log, adapters = setup(tmp_path)
    pol = CapabilityPolicy(defaults={"denial_of_service": True})
    a = mk_action(capability_required="denial_of_service")
    r = authorize_and_execute(a, scope_local(), pol, log,
                              adapters=adapters, grant_key=KEY, grant=mk_grant(a))
    assert not r.executed and r.denial is Denial.GATE_BLOCKED
    assert adapters["fake"].calls == 0


# --- approval flow (INV-2 / INV-15) ------------------------------------------
def test_needs_approval_without_approval_pends(tmp_path):
    log, adapters = setup(tmp_path)
    a = mk_action(capability_required="safe_scanning")  # not enabled -> needs approval
    r = authorize_and_execute(a, scope_local(), policy_auto(), log,
                              adapters=adapters, grant_key=KEY, grant=mk_grant(a))
    assert not r.executed and r.denial is Denial.NEEDS_APPROVAL
    assert EventKind.APPROVAL_PENDING in [e.kind for e in log.events("op1")]
    assert adapters["fake"].calls == 0


def test_needs_approval_with_valid_approval_executes(tmp_path):
    log, adapters = setup(tmp_path)
    a = mk_action(capability_required="safe_scanning")
    r = authorize_and_execute(a, scope_local(), policy_auto(), log,
                              adapters=adapters, grant_key=KEY,
                              approval=mk_approval(a), grant=mk_grant(a))
    assert r.executed and adapters["fake"].calls == 1


def test_stale_approval_after_mutation_rejected(tmp_path):
    log, adapters = setup(tmp_path)
    a = mk_action(capability_required="safe_scanning")
    approval = mk_approval(a)  # bound to original action hash
    mutated = a.model_copy(update={"targets": ["https://app.local/admin"]})
    # grant must match the mutated action to reach the approval check
    r = authorize_and_execute(mutated, scope_local(), policy_auto(), log,
                              adapters=adapters, grant_key=KEY,
                              approval=approval, grant=mk_grant(mutated))
    assert not r.executed and r.denial is Denial.NO_VALID_APPROVAL


# --- INV-26 grant integrity ---------------------------------------------------
def test_auto_action_missing_grant_denied(tmp_path):
    log, adapters = setup(tmp_path)
    a = mk_action()
    r = authorize_and_execute(a, scope_local(), policy_auto(), log,
                              adapters=adapters, grant_key=KEY, grant=None)
    assert not r.executed and r.denial is Denial.BAD_GRANT
    assert adapters["fake"].calls == 0


def test_tampered_grant_denied(tmp_path):
    log, adapters = setup(tmp_path)
    a = mk_action()
    grant = mk_grant(a).model_copy(update={"approved_profile": "sqlmap_os_shell"})
    r = authorize_and_execute(a, scope_local(), policy_auto(), log,
                              adapters=adapters, grant_key=KEY, grant=grant)
    assert not r.executed and r.denial is Denial.BAD_GRANT


# --- INV-5 idempotency --------------------------------------------------------
def test_replay_reuses_and_does_not_rerun(tmp_path):
    log, adapters = setup(tmp_path)
    a = mk_action()
    first = authorize_and_execute(a, scope_local(), policy_auto(), log,
                                  adapters=adapters, grant_key=KEY, grant=mk_grant(a))
    second = authorize_and_execute(a, scope_local(), policy_auto(), log,
                                   adapters=adapters, grant_key=KEY, grant=mk_grant(a))
    assert first.executed and not first.reused
    assert second.executed and second.reused
    assert second.result == first.result
    assert adapters["fake"].calls == 1  # never executed twice


# --- INV-10 emergency stop ----------------------------------------------------
def test_emergency_stop_halts_new_execution(tmp_path):
    log, adapters = setup(tmp_path)
    log.append("op1", EventKind.EMERGENCY_STOP, {"by": "operator"})
    a = mk_action()
    r = authorize_and_execute(a, scope_local(), policy_auto(), log,
                              adapters=adapters, grant_key=KEY, grant=mk_grant(a))
    assert not r.executed and r.denial is Denial.EMERGENCY_STOP
    assert adapters["fake"].calls == 0


# --- INV-7/22/26 secrets resolve only in the execution plane ------------------
def test_secrets_resolved_only_in_executor(tmp_path):
    log, adapters = setup(tmp_path)
    a = mk_action()
    resolver = SecretResolver()
    resolver.put("vault://op1/user-a", "s3cr3t-token")
    grant = mk_grant(a, creds=["vault://op1/user-a"])
    r = authorize_and_execute(a, scope_local(), policy_auto(), log,
                              adapters=adapters, grant_key=KEY, grant=grant, secrets=resolver)
    assert r.executed
    # adapter saw the reference key, never the value; value never entered the log
    assert r.result["secrets_seen"] == ["vault://op1/user-a"]
    for e in log.events("op1"):
        assert "s3cr3t-token" not in str(e.payload)
