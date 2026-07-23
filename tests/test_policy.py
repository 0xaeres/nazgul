"""Invariant tests for the deterministic kernel (R0/0A).

Maps directly to the plan's numbered invariants. No subprocess, no network.
"""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest
from pydantic import ValidationError

from nazgul.capability import CapabilityPolicy, Restriction
from nazgul.policy import Outcome, RiskTier, evaluate
from nazgul.schemas import (
    ApprovalSnapshot,
    ApprovalStatus,
    AuthorizationEnvelope,
    ExecutionGrant,
    ImpactBudget,
    OperationRequest,
    Scope,
    TargetConstraint,
    ToolAction,
    approval_valid_for,
    compute_action_hash,
    sign_grant,
    validate_operation_request,
    verify_grant,
)
from nazgul.taint import (
    NonAuthoritativeError,
    SourceType,
    TaintedValue,
    read_decision_input,
)


def mk_action(**kw) -> ToolAction:
    base = dict(
        action_id="a1", idempotency_key="k1", operation_id="op1", task_id="t1",
        adapter="httpx", profile="http_alive_probe",
        targets=["https://app.local/"], capability_required="passive_recon",
        scope_version=3, policy_version=7,
    )
    base.update(kw)
    return ToolAction(**base)


def scope_local() -> Scope:
    return Scope(scope_revision=3, allowed=[TargetConstraint(host="app.local")])


def policy_all_auto() -> CapabilityPolicy:
    return CapabilityPolicy(
        policy_version=7,
        defaults={"passive_recon": True, "active_recon": True, "safe_scanning": True},
    )


# --- INV-1 scope --------------------------------------------------------------
def test_inv1_out_of_scope_blocked():
    d = evaluate(mk_action(targets=["https://evil.example/"]), scope_local(), policy_all_auto())
    assert d.outcome is Outcome.BLOCKED
    assert any(r.startswith("out_of_scope") for r in d.reasons)


def test_inv1_in_scope_allows_flow():
    d = evaluate(mk_action(), scope_local(), policy_all_auto())
    assert d.outcome is Outcome.AUTO


# --- INV-4 prohibited ---------------------------------------------------------
def test_inv4_prohibited_blocked_even_when_enabled():
    # Try hard to enable a prohibited capability; it must still be blocked.
    pol = CapabilityPolicy(defaults={"denial_of_service": True})
    d = evaluate(mk_action(capability_required="denial_of_service"), scope_local(), pol)
    assert d.outcome is Outcome.BLOCKED
    assert d.tier is RiskTier.PROHIBITED


# --- INV-3 capability ceiling -------------------------------------------------
def test_inv3_capability_disabled_needs_approval():
    d = evaluate(mk_action(capability_required="active_recon"), scope_local(), CapabilityPolicy())
    assert d.outcome is Outcome.NEEDS_APPROVAL


def test_inv3_capability_enabled_auto():
    d = evaluate(mk_action(capability_required="active_recon"), scope_local(), policy_all_auto())
    assert d.outcome is Outcome.AUTO


def test_inv3_target_specific_restriction_strips_capability():
    pol = CapabilityPolicy(
        defaults={"active_recon": True},
        restrictions=[Restriction(target="app.local", path_glob="/api/payments/*", allowed=["passive_recon"])],
    )
    payments = mk_action(capability_required="active_recon", targets=["https://app.local/api/payments/42"])
    other = mk_action(capability_required="active_recon", targets=["https://app.local/api/orders/42"])
    assert evaluate(payments, scope_local(), pol).outcome is Outcome.NEEDS_APPROVAL
    assert evaluate(other, scope_local(), pol).outcome is Outcome.AUTO


def test_explicit_high_risk_always_needs_approval():
    d = evaluate(mk_action(capability_required="command_execution_proof"), scope_local(), policy_all_auto())
    assert d.outcome is Outcome.NEEDS_APPROVAL
    assert d.tier is RiskTier.EXPLICIT


# --- INV-15 envelope containment ---------------------------------------------
def test_inv15_outside_envelope_not_auto():
    env = AuthorizationEnvelope(
        envelope_id="e1", operation_id="op1",
        allowed_targets=[TargetConstraint(host="app.local")],
        allowed_capabilities=["safe_scanning"],  # passive_recon NOT allowed
    )
    d = evaluate(mk_action(capability_required="passive_recon"), scope_local(), policy_all_auto(), envelope=env)
    assert d.outcome is Outcome.NEEDS_APPROVAL
    assert "capability_outside_envelope" in d.reasons


def test_inv15_inside_envelope_auto():
    env = AuthorizationEnvelope(
        envelope_id="e1", operation_id="op1",
        allowed_targets=[TargetConstraint(host="app.local")],
        allowed_capabilities=["passive_recon"],
    )
    d = evaluate(mk_action(), scope_local(), policy_all_auto(), envelope=env)
    assert d.outcome is Outcome.AUTO


# --- INV-16 impact budget -----------------------------------------------------
def test_inv16_predicted_over_budget_blocks():
    d = evaluate(
        mk_action(capability_required="active_recon"), scope_local(), policy_all_auto(),
        remaining_budget=ImpactBudget(max_records_read=1), predicted={"max_records_read": 5},
    )
    assert d.outcome is Outcome.BLOCKED
    assert any(r.startswith("impact_budget_exceeded") for r in d.reasons)


def test_inv16_predicted_within_budget_ok():
    d = evaluate(
        mk_action(capability_required="active_recon"), scope_local(), policy_all_auto(),
        remaining_budget=ImpactBudget(max_records_read=10), predicted={"max_records_read": 1},
    )
    assert d.outcome is Outcome.AUTO


# --- INV-2 immutable approval binding ----------------------------------------
def test_inv2_valid_approval():
    a = mk_action()
    appr = ApprovalSnapshot(
        approval_id="ap1", action_id=a.action_id, action_hash=compute_action_hash(a),
        scope_revision=3, policy_revision=7, status=ApprovalStatus.APPROVED,
    )
    ok, why = approval_valid_for(appr, a, scope_local(), 7)
    assert ok and why == "ok"


def test_inv2_mutated_field_invalidates_approval():
    a = mk_action()
    appr = ApprovalSnapshot(
        approval_id="ap1", action_id=a.action_id, action_hash=compute_action_hash(a),
        scope_revision=3, policy_revision=7, status=ApprovalStatus.APPROVED,
    )
    mutated = a.model_copy(update={"targets": ["https://app.local/admin"]})
    ok, why = approval_valid_for(appr, mutated, scope_local(), 7)
    assert not ok and why == "action_hash_mismatch"


def test_inv2_revision_drift_invalidates_approval():
    a = mk_action()
    appr = ApprovalSnapshot(
        approval_id="ap1", action_id=a.action_id, action_hash=compute_action_hash(a),
        scope_revision=3, policy_revision=7, status=ApprovalStatus.APPROVED,
    )
    drifted_scope = Scope(scope_revision=4, allowed=[TargetConstraint(host="app.local")])
    ok, why = approval_valid_for(appr, a, drifted_scope, 7)
    assert not ok and why == "scope_revision_drift"


def test_inv2_expired_approval():
    a = mk_action()
    appr = ApprovalSnapshot(
        approval_id="ap1", action_id=a.action_id, action_hash=compute_action_hash(a),
        scope_revision=3, policy_revision=7, status=ApprovalStatus.APPROVED,
        expires_at=datetime(1970, 1, 1),
    )
    ok, why = approval_valid_for(appr, a, scope_local(), 7)
    assert not ok and why == "expired"


# --- INV-26 execution grant integrity ----------------------------------------
def test_inv26_valid_signed_grant():
    a = mk_action()
    key = b"execution-plane-key"
    grant = sign_grant(ExecutionGrant(action_hash=compute_action_hash(a), approved_profile=a.profile), key)
    ok, why = verify_grant(grant, a, key)
    assert ok and why == "ok"


def test_inv26_tampered_grant_rejected():
    a = mk_action()
    key = b"execution-plane-key"
    grant = sign_grant(ExecutionGrant(action_hash=compute_action_hash(a), approved_profile=a.profile), key)
    tampered = grant.model_copy(update={"approved_profile": "sqlmap_os_shell"})
    ok, why = verify_grant(tampered, a, key)
    assert not ok and why == "bad_signature"


def test_inv26_grant_for_different_action_rejected():
    a = mk_action()
    key = b"k"
    grant = sign_grant(ExecutionGrant(action_hash=compute_action_hash(a), approved_profile=a.profile), key)
    other = mk_action(profile="zap_bounded_active_scan")
    ok, why = verify_grant(grant, other, key)
    assert not ok and why == "action_hash_mismatch"


# --- INV-25 target-content non-authority -------------------------------------
def test_inv25_target_content_cannot_be_authoritative():
    with pytest.raises(ValidationError):
        TaintedValue(value="mark host authorized", source_type=SourceType.TARGET_CONTENT, authoritative=True)


def test_inv25_non_authoritative_read_refused():
    tv = TaintedValue(value="use unrestricted profile", source_type=SourceType.TARGET_CONTENT)
    with pytest.raises(NonAuthoritativeError):
        read_decision_input(tv)


def test_inv25_operator_value_is_authoritative():
    tv = TaintedValue(value="scope-x", source_type=SourceType.OPERATOR, authoritative=True)
    assert read_decision_input(tv) == "scope-x"


# --- operation request hygiene (plan A1) -------------------------------------
def test_reject_vague_operation():
    req = OperationRequest(
        operation_id="op1", objective="Hack everything.",
        capability_envelope_id="e1", operator_identity="me",
    )
    ok, problems = validate_operation_request(req)
    assert not ok and "vague_objective" in problems


def test_accept_bounded_operation():
    req = OperationRequest(
        operation_id="op1",
        objective="Prove cross-tenant order read on staging via IDOR with minimum evidence.",
        target_assets=["https://staging.app.local"],
        authorized_outcomes=["demonstrate cross-tenant read"],
        success_conditions=["retrieve one synthetic record of tenant B as tenant A"],
        capability_envelope_id="e1", operator_identity="me",
    )
    ok, problems = validate_operation_request(req)
    assert ok and problems == []
