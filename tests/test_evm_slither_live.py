"""Live Slither run through the chokepoint (auto-skips until toolchain present).

Proves the thesis on a real tool: find-on-vulnerable, silent-on-patched, with
the finding flowing through authorize_and_execute exactly like the canned test.
Activates automatically once `slither` (and a `solc`) are installed.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from nazgul.capability import CapabilityPolicy
from nazgul.executor import authorize_and_execute
from nazgul.schemas import (
    ExecutionGrant,
    Scope,
    TargetConstraint,
    ToolAction,
    compute_action_hash,
    sign_grant,
)
from nazgul.state.event_log import EventLog
from nazgul.tools.adapters.evm.adapters import SlitherAdapter
from nazgul.tools.adapters.evm.subprocess_providers import slither_provider

pytestmark = pytest.mark.skipif(
    shutil.which("slither") is None or shutil.which("solc") is None,
    reason="slither/solc not installed (run the R1 toolchain install)",
)

KEY = b"execution-plane-key"
FIXTURES = Path(__file__).parent / "fixtures" / "evm"


def _run(tmp_path, source_path: str):
    log = EventLog(tmp_path / "e.db")
    adapters = {"slither": SlitherAdapter(raw_provider=slither_provider)}
    a = ToolAction(
        action_id="a1", idempotency_key="k1", operation_id="op1", task_id="t1",
        adapter="slither", profile="evm_static_analysis",
        targets=["evm://0xVault"], capability_required="evm_static",
        options={"source_path": source_path},
    )
    scope = Scope(allowed=[TargetConstraint(host="0xvault")])
    policy = CapabilityPolicy(defaults={"evm_static": True})
    grant = sign_grant(ExecutionGrant(action_hash=compute_action_hash(a), approved_profile=a.profile), KEY)
    return authorize_and_execute(a, scope, policy, log, adapters=adapters, grant_key=KEY, grant=grant)


def test_live_slither_flags_reentrancy_on_vulnerable(tmp_path):
    r = _run(tmp_path, str(FIXTURES / "VaultVulnerable.sol"))
    assert r.executed, r.reasons
    detectors = [f["detector"] for f in r.result["findings"]]
    assert any("reentrancy" in d for d in detectors), detectors


def test_live_slither_silent_on_patched(tmp_path):
    r = _run(tmp_path, str(FIXTURES / "VaultFixed.sol"))
    assert r.executed, r.reasons
    detectors = [f["detector"] for f in r.result["findings"]]
    assert "reentrancy-eth" not in detectors, detectors
