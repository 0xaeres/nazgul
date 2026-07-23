"""Live confirmed-impact tests: each vuln class must reach CONFIRMED via a real
Foundry PoC that measures on-chain state, routed through the chokepoint.

Auto-skips where slither/forge are absent; runs here. Extended one class at a
time as measured-impact PoCs land.
"""

from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path

import pytest

from nazgul.pipeline import AssessmentInput, assess
from nazgul.state.event_log import EventLog
from nazgul.tools.adapters.evm.subprocess_providers import (
    foundry_fork_provider,
    foundry_local_provider,
    slither_provider,
)

pytestmark = pytest.mark.skipif(
    shutil.which("slither") is None or shutil.which("forge") is None,
    reason="slither/forge not installed",
)

FIX = Path(__file__).parent / "fixtures"


def _confirm(class_dir: str, source_rel: str, vuln_class: str, *, local: bool = False):
    root = FIX / class_dir
    log = EventLog(os.path.join(tempfile.mkdtemp(prefix="nazgul-conf-"), "e.db"))
    rep = assess(
        AssessmentInput(
            contract_source=str(root / source_rel), target=f"evm://{vuln_class}",
            foundry_poc_root=str(root), vuln_class_hint=vuln_class,
        ),
        log=log, key=b"k", slither_provider=slither_provider,
        sim_provider=foundry_local_provider if local else foundry_fork_provider,
    )
    statuses = [(f.vulnerability_class, f.status) for f in rep.findings]
    assert any(f.vulnerability_class == vuln_class and f.status == "confirmed" for f in rep.findings), statuses
    return rep


def test_unchecked_call_confirmed():
    _confirm("foundry-unchecked-call", "src/RefundBank.sol", "unchecked-call")


def test_uninitialized_confirmed():
    _confirm("foundry-uninitialized", "src/Payroll.sol", "uninitialized")


def test_bad_randomness_confirmed():
    _confirm("foundry-bad-randomness", "src/Lottery.sol", "bad-randomness")


def test_arithmetic_confirmed():
    _confirm("foundry-arithmetic", "src/RewardPool.sol", "arithmetic")


def test_dos_confirmed():
    _confirm("foundry-dos", "src/Piggy.sol", "dos")
