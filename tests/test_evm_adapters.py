"""EVM adapter shapes proven THROUGH the composed chokepoint (R1 spike).

No real binaries: canned tool output is injected via the raw_provider seam.
The default (unwired) provider degrades gracefully, proving deferral is safe.
"""

from __future__ import annotations

from nazgul.capability import CapabilityPolicy
from nazgul.executor import Denial, authorize_and_execute
from nazgul.schemas import (
    ExecutionGrant,
    Scope,
    TargetConstraint,
    ToolAction,
    compute_action_hash,
    sign_grant,
)
from nazgul.state.event_log import EventKind, EventLog
from nazgul.tools.adapters.evm.adapters import EvmSimAdapter, SlitherAdapter
from nazgul.tools.adapters.evm.normalize import parse_slither
from nazgul.tools.adapters.evm.profiles import PROFILES

KEY = b"execution-plane-key"

SLITHER_JSON = {
    "success": True,
    "results": {"detectors": [{
        "check": "reentrancy-eth",
        "impact": "High",
        "confidence": "Medium",
        "description": "Reentrancy in Vault.withdraw(): external call before state update",
        "elements": [
            {"type": "function", "name": "withdraw", "source_mapping": {"lines": [40, 41, 42]}},
            {"type": "contract", "name": "Vault", "source_mapping": {"lines": [10]}},
        ],
    }]},
}

FORK_RESULT = {
    "chain_id": 1,
    "block": 19_000_000,
    "attacker": "0xatk",
    "victim": "0xvault",
    "code_hashes": {"0xvault": "0xabc123"},
    "pre": {"0xatk": 0, "0xvault": 100},
    "post": {"0xatk": 100, "0xvault": 0},
    "invariants": {"vault_solvency": False},   # broken by the attack
}


def scope_evm() -> Scope:
    return Scope(scope_revision=1, allowed=[TargetConstraint(host="0xvault")])


def policy_evm() -> CapabilityPolicy:
    return CapabilityPolicy(policy_version=1, defaults={"evm_static": True, "evm_fork_sim": True})


def mk_action(profile_id: str, **kw) -> ToolAction:
    prof = PROFILES[profile_id]
    base = dict(
        action_id="a1", idempotency_key="k1", operation_id="op1", task_id="t1",
        adapter=kw.pop("adapter", "slither"), profile=profile_id,
        targets=["evm://0xVault"], capability_required=prof.capability_required,
    )
    base.update(kw)
    return ToolAction(**base)


def grant_for(action: ToolAction) -> ExecutionGrant:
    return sign_grant(ExecutionGrant(action_hash=compute_action_hash(action), approved_profile=action.profile), KEY)


# --- pure normalizer ----------------------------------------------------------
def test_parse_slither_typed_finding():
    findings = parse_slither(SLITHER_JSON)
    assert len(findings) == 1
    f = findings[0]
    assert f.detector == "reentrancy-eth" and f.severity == "high"
    assert f.contract == "Vault" and f.function == "withdraw"
    assert 40 in f.lines


# --- through the chokepoint ---------------------------------------------------
def test_slither_runs_through_chokepoint(tmp_path):
    log = EventLog(tmp_path / "e.db")
    adapters = {"slither": SlitherAdapter(raw_provider=lambda a, s: SLITHER_JSON)}
    a = mk_action("evm_static_analysis")
    r = authorize_and_execute(a, scope_evm(), policy_evm(), log,
                              adapters=adapters, grant_key=KEY, grant=grant_for(a))
    assert r.executed and r.result["finding_count"] == 1
    assert r.result["findings"][0]["detector"] == "reentrancy-eth"
    assert EventKind.TOOL_EXECUTION_COMPLETED in [e.kind for e in log.events("op1")]


def test_fork_measures_impact(tmp_path):
    log = EventLog(tmp_path / "e.db")
    adapters = {"evm_sim": EvmSimAdapter(raw_provider=lambda a, s: FORK_RESULT)}
    a = mk_action("evm_fork_simulation", adapter="evm_sim")
    r = authorize_and_execute(a, scope_evm(), policy_evm(), log,
                              adapters=adapters, grant_key=KEY, grant=grant_for(a))
    assert r.executed
    ev = r.result["evidence"]
    assert ev["attacker_profit"] == 100 and ev["protocol_loss"] == 100
    assert ev["invariant_results"]["vault_solvency"] is False
    assert ev["code_hashes"]["0xvault"] == "0xabc123"   # every fork records code hashes (INV-24)


def test_unwired_toolchain_degrades_gracefully(tmp_path):
    log = EventLog(tmp_path / "e.db")
    adapters = {"slither": SlitherAdapter()}   # default provider: raises ToolchainMissing
    a = mk_action("evm_static_analysis")
    r = authorize_and_execute(a, scope_evm(), policy_evm(), log,
                              adapters=adapters, grant_key=KEY, grant=grant_for(a))
    assert not r.executed and r.denial is Denial.GATE_BLOCKED
    assert any("adapter_error" in reason for reason in r.reasons)


def test_live_transaction_never_auto(tmp_path):
    log = EventLog(tmp_path / "e.db")
    adapters = {"evm_sim": EvmSimAdapter(raw_provider=lambda a, s: FORK_RESULT)}
    a = mk_action("evm_live_transaction", adapter="evm_sim")  # capability live_transaction
    r = authorize_and_execute(a, scope_evm(), policy_evm(), log,
                              adapters=adapters, grant_key=KEY, grant=grant_for(a))
    # EXPLICIT high-risk: gated even with a valid grant and enabled policy.
    assert not r.executed and r.denial is Denial.NEEDS_APPROVAL
