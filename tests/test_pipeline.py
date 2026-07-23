"""Verification-loop composition tests (canned providers, no tools needed).

Proves the static -> [sim] -> judge -> report wiring deterministically:
static alone = likely; static + measured sim = confirmed; predicted-but-absent
= rejected. Real-tool coverage is in the *_live tests.
"""

from __future__ import annotations

from nazgul.pipeline import AssessmentInput, assess
from nazgul.state.event_log import EventLog

KEY = b"k"

SLITHER_REENTRANCY = {
    "results": {"detectors": [{
        "check": "reentrancy-eth", "impact": "High", "confidence": "Medium",
        "description": "Reentrancy in Vault.withdraw()",
        "elements": [{"type": "function", "name": "withdraw", "source_mapping": {"lines": [42]}}],
    }]},
}
SLITHER_CLEAN = {"results": {"detectors": []}}

FORK_DRAIN = {
    "execution_mode": "local_fresh_chain", "vuln_class": "reentrancy",
    "attacker": "0xatk", "victim": "0xvault",
    "pre": {"0xatk": 1, "0xvault": 5}, "post": {"0xatk": 6, "0xvault": 0},
    "invariants": {"vault_solvency": False},
}


def _assess(tmp_path, slither, sim=None, poc=None, hint=None):
    return assess(
        AssessmentInput(contract_source="Vault.sol", target="evm://Vault",
                        foundry_poc_root=poc, vuln_class_hint=hint),
        log=EventLog(tmp_path / "e.db"), key=KEY,
        slither_provider=lambda a, s: slither,
        sim_provider=(lambda a, s: sim) if sim is not None else None,
    )


def test_static_only_is_likely(tmp_path):
    rep = _assess(tmp_path, SLITHER_REENTRANCY)
    assert len(rep.findings) == 1
    f = rep.findings[0]
    assert f.vulnerability_class == "reentrancy" and f.status == "likely"
    assert rep.validator_problems == []


def test_static_plus_sim_is_confirmed(tmp_path):
    rep = _assess(tmp_path, SLITHER_REENTRANCY, sim=FORK_DRAIN, poc="tests/fixtures/foundry")
    f = next(f for f in rep.findings if f.vulnerability_class == "reentrancy")
    assert f.status == "confirmed"
    assert "attacker_profit:5" in f.evidence
    assert "confirmed" in rep.reports["executive"].lower()
    assert rep.validator_problems == []
    assert rep.event_count > 0  # both tool steps + audit recorded


def test_predicted_but_clean_is_rejected(tmp_path):
    rep = _assess(tmp_path, SLITHER_CLEAN, hint="reentrancy")
    f = rep.findings[0]
    assert f.vulnerability_class == "reentrancy" and f.status == "rejected"
    # a rejected finding must not appear as a confirmed exposure
    assert "No confirmed exposures" in rep.reports["executive"]
