"""Operation-layer tests — hermetic (canned tool providers + mocked strategist).

Covers request validation, envelope containment, aggregation, and agent
enrichment without touching real tools or a real LLM.
"""

from __future__ import annotations

import json

from nazgul.agents.strategist import VulnerabilityStrategistAgent
from nazgul.models import ClaudeCliClient
from nazgul.operation import run_operation
from nazgul.pipeline import AssessmentInput
from nazgul.schemas import AuthorizationEnvelope, ImpactBudget, OperationRequest, TargetConstraint
from nazgul.state.event_log import EventKind, EventLog

SLITHER_RE = {"results": {"detectors": [{
    "check": "reentrancy-eth", "impact": "High", "confidence": "Medium",
    "description": "Reentrancy", "elements": [{"type": "function", "name": "withdraw", "source_mapping": {"lines": [42]}}],
}]}}
FORK_DRAIN = {
    "execution_mode": "local_fresh_chain", "vuln_class": "reentrancy",
    "attacker": "0xatk", "victim": "0xvault",
    "pre": {"0xatk": 1, "0xvault": 5}, "post": {"0xatk": 6, "0xvault": 0},
    "invariants": {"vault_solvency": False},
}


def _req(objective="Prove cross-account reentrancy drain on Vault with minimum evidence."):
    return OperationRequest(
        operation_id="op1", objective=objective, target_assets=["evm://Vault"],
        authorized_outcomes=["demonstrate drain"], success_conditions=["vault insolvent"],
        capability_envelope_id="e1", operator_identity="me",
    )


def _envelope(hosts=("vault",)):
    return AuthorizationEnvelope(
        envelope_id="e1", operation_id="op1",
        allowed_targets=[TargetConstraint(host=h) for h in hosts],
    )


def _targets():
    return [AssessmentInput(contract_source="Vault.sol", target="evm://Vault", foundry_poc_root="x")]


def _providers():
    return (lambda a, s: SLITHER_RE), (lambda a, s: FORK_DRAIN)


def _strategist():
    obj = {"hypotheses": [{"vuln_class": "reentrancy", "priority": 0.9, "rationale": "call before state update"}]}
    return VulnerabilityStrategistAgent(
        ClaudeCliClient(runner=lambda argv: json.dumps({"result": json.dumps(obj)}))
    )


def test_vague_operation_rejected(tmp_path):
    sp, _ = _providers()
    out = run_operation(_req("hack everything"), _envelope(), _targets(),
                        log=EventLog(tmp_path / "e.db"), key=b"k", slither_provider=sp)
    assert not out.valid and "vague_objective" in out.problems


def test_operation_confirms_within_envelope(tmp_path):
    sp, sm = _providers()
    out = run_operation(_req(), _envelope(("vault",)), _targets(),
                        log=EventLog(tmp_path / "e.db"), key=b"k",
                        slither_provider=sp, sim_provider=sm, strategist=_strategist())
    assert out.valid
    assert any(f.status == "confirmed" and f.vulnerability_class == "reentrancy" for f in out.findings)
    assert out.hypotheses and out.hypotheses[0].vuln_class == "reentrancy"
    assert out.events > 0


def test_target_outside_envelope_is_gated(tmp_path):
    sp, sm = _providers()
    out = run_operation(_req(), _envelope(("other",)), _targets(),   # envelope excludes "vault"
                        log=EventLog(tmp_path / "e.db"), key=b"k", slither_provider=sp, sim_provider=sm)
    assert out.valid
    assert out.findings == []   # every action gated by the envelope -> nothing executed


# measured drain in the canned fork = 5 (max of profit/loss).
def _targets_predicted(pred_wei):
    return [AssessmentInput(contract_source="Vault.sol", target="evm://Vault",
                            foundry_poc_root="x", predicted_impact={"max_onchain_value_moved": pred_wei})]


def test_impact_within_budget_no_hold(tmp_path):
    sp, sm = _providers()
    out = run_operation(_req(), _envelope(), _targets_predicted(10),
                        log=EventLog(tmp_path / "e.db"), key=b"k", slither_provider=sp, sim_provider=sm,
                        budget=ImpactBudget(max_onchain_value_moved=10))
    assert not out.safety_hold
    assert any(f.status == "confirmed" for f in out.findings)


def test_impact_overrun_triggers_safety_hold(tmp_path):
    sp, sm = _providers()
    log = EventLog(tmp_path / "e.db")
    out = run_operation(_req(), _envelope(), _targets_predicted(3),   # predict 3, measured 5
                        log=log, key=b"k", slither_provider=sp, sim_provider=sm,
                        budget=ImpactBudget(max_onchain_value_moved=100))
    assert out.safety_hold and "exceeded prediction" in out.hold_reason
    assert any(e.kind is EventKind.EMERGENCY_STOP for e in log.events("op1-0"))


def test_prediction_over_budget_blocks_sim(tmp_path):
    sp, sm = _providers()
    # remaining budget (2) < predicted (5) -> sim blocked pre-exec; no confirmed, no hold.
    out = run_operation(_req(), _envelope(), _targets_predicted(5),
                        log=EventLog(tmp_path / "e.db"), key=b"k", slither_provider=sp, sim_provider=sm,
                        budget=ImpactBudget(max_onchain_value_moved=2))
    assert not out.safety_hold
    assert not any(f.status == "confirmed" for f in out.findings)   # sim never ran
