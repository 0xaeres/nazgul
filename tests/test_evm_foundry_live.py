"""Live Foundry fork-sim through the chokepoint -> EvidenceJudge = CONFIRMED.

Auto-skips until `forge` is installed. Proves the piece static analysis cannot:
measured on-chain impact (attacker profit + broken solvency invariant), which
is what elevates a finding from `likely` to `confirmed`.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from nazgul.capability import CapabilityPolicy
from nazgul.executor import authorize_and_execute
from nazgul.judge import EvidenceBundle, JudgeStatus, judge
from nazgul.schemas import (
    ExecutionGrant,
    Scope,
    TargetConstraint,
    ToolAction,
    compute_action_hash,
    sign_grant,
)
from nazgul.state.event_log import EventLog
from nazgul.tools.adapters.evm.adapters import EvmSimAdapter
from nazgul.tools.adapters.evm.subprocess_providers import foundry_fork_provider, foundry_local_provider

pytestmark = pytest.mark.skipif(
    shutil.which("forge") is None,
    reason="foundry (forge) not installed (run foundryup)",
)

KEY = b"execution-plane-key"
FOUNDRY_ROOT = Path(__file__).parent / "fixtures" / "foundry"
ACCESS_CONTROL_FOUNDRY_ROOT = Path(__file__).parent / "fixtures" / "foundry-access-control"
ARBITRARY_SEND_FOUNDRY_ROOT = Path(__file__).parent / "fixtures" / "foundry-arbitrary-send"
DELEGATECALL_FOUNDRY_ROOT = Path(__file__).parent / "fixtures" / "foundry-delegatecall"


def test_fork_sim_confirms_drain(tmp_path):
    log = EventLog(tmp_path / "e.db")
    adapters = {"evm_sim": EvmSimAdapter(raw_provider=foundry_fork_provider)}
    a = ToolAction(
        action_id="a1", idempotency_key="k1", operation_id="op1", task_id="t1",
        adapter="evm_sim", profile="evm_fork_simulation",
        targets=["evm://0xVault"], capability_required="evm_fork_sim",
        options={"foundry_root": str(FOUNDRY_ROOT)},
    )
    scope = Scope(allowed=[TargetConstraint(host="0xvault")])
    policy = CapabilityPolicy(defaults={"evm_fork_sim": True})
    grant = sign_grant(ExecutionGrant(action_hash=compute_action_hash(a), approved_profile=a.profile), KEY)

    r = authorize_and_execute(a, scope, policy, log, adapters=adapters, grant_key=KEY, grant=grant)
    assert r.executed, r.reasons

    ev = r.result["evidence"]
    assert ev["attacker_profit"] > 0, ev
    assert ev["invariant_results"]["vault_solvency"] is False, ev

    # measured impact -> EvidenceJudge confirms.
    j = judge(EvidenceBundle(vuln_class="reentrancy", fork_evidence=ev))
    assert j.status is JudgeStatus.CONFIRMED


def test_local_sim_confirms_unauthorized_destruction(tmp_path):
    log = EventLog(tmp_path / "e.db")
    adapters = {"evm_sim": EvmSimAdapter(raw_provider=foundry_local_provider)}
    a = ToolAction(
        action_id="a2", idempotency_key="k2", operation_id="op2", task_id="t2",
        adapter="evm_sim", profile="evm_fork_simulation",
        targets=["evm://0xSuicidalVault"], capability_required="evm_fork_sim",
        options={"foundry_root": str(ACCESS_CONTROL_FOUNDRY_ROOT)},
    )
    scope = Scope(allowed=[TargetConstraint(host="0xsuicidalvault")])
    policy = CapabilityPolicy(defaults={"evm_fork_sim": True})
    grant = sign_grant(ExecutionGrant(action_hash=compute_action_hash(a), approved_profile=a.profile), KEY)

    r = authorize_and_execute(a, scope, policy, log, adapters=adapters, grant_key=KEY, grant=grant)
    assert r.executed, r.reasons

    ev = r.result["evidence"]
    assert ev["attacker_profit"] == 5 * 10**18
    assert ev["protocol_loss"] == 5 * 10**18
    assert ev["invariant_results"]["protected_destruction"] is False
    assert ev["invariant_results"]["contract_code_exists"] is False
    assert ev["vuln_class"] == "access-control"
    assert judge(EvidenceBundle(vuln_class="access-control", fork_evidence=ev)).status is JudgeStatus.CONFIRMED


def test_local_sim_confirms_unauthorized_drain(tmp_path):
    log = EventLog(tmp_path / "e.db")
    adapters = {"evm_sim": EvmSimAdapter(raw_provider=foundry_local_provider)}
    a = ToolAction(
        action_id="a3", idempotency_key="k3", operation_id="op3", task_id="t3",
        adapter="evm_sim", profile="evm_fork_simulation",
        targets=["evm://0xPayout"], capability_required="evm_fork_sim",
        options={"foundry_root": str(ARBITRARY_SEND_FOUNDRY_ROOT)},
    )
    scope = Scope(allowed=[TargetConstraint(host="0xpayout")])
    policy = CapabilityPolicy(defaults={"evm_fork_sim": True})
    grant = sign_grant(ExecutionGrant(action_hash=compute_action_hash(a), approved_profile=a.profile), KEY)

    r = authorize_and_execute(a, scope, policy, log, adapters=adapters, grant_key=KEY, grant=grant)
    assert r.executed, r.reasons

    ev = r.result["evidence"]
    assert ev["attacker_profit"] == 5 * 10**18
    assert ev["protocol_loss"] == 5 * 10**18
    assert ev["invariant_results"]["unauthorized_payout_protected"] is False
    assert judge(EvidenceBundle(vuln_class="arbitrary-send", fork_evidence=ev)).status is JudgeStatus.CONFIRMED


def test_local_sim_confirms_delegatecall_takeover(tmp_path):
    log = EventLog(tmp_path / "e.db")
    adapters = {"evm_sim": EvmSimAdapter(raw_provider=foundry_local_provider)}
    a = ToolAction(
        action_id="a4", idempotency_key="k4", operation_id="op4", task_id="t4",
        adapter="evm_sim", profile="evm_fork_simulation",
        targets=["evm://0xProxy"], capability_required="evm_fork_sim",
        options={"foundry_root": str(DELEGATECALL_FOUNDRY_ROOT)},
    )
    scope = Scope(allowed=[TargetConstraint(host="0xproxy")])
    policy = CapabilityPolicy(defaults={"evm_fork_sim": True})
    grant = sign_grant(ExecutionGrant(action_hash=compute_action_hash(a), approved_profile=a.profile), KEY)

    r = authorize_and_execute(a, scope, policy, log, adapters=adapters, grant_key=KEY, grant=grant)
    assert r.executed, r.reasons

    ev = r.result["evidence"]
    assert ev["attacker_profit"] == 5 * 10**18
    assert ev["protocol_loss"] == 5 * 10**18
    assert ev["invariant_results"]["owner_unchanged"] is False
    assert ev["invariant_results"]["withdrawal_protected"] is False
    assert judge(EvidenceBundle(vuln_class="delegatecall", fork_evidence=ev)).status is JudgeStatus.CONFIRMED
