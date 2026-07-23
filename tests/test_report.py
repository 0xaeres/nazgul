"""Report assembly + deterministic validator tests (plan Phase J / 1C)."""

from __future__ import annotations

from nazgul.judge import EvidenceBundle, JudgeStatus, judge
from nazgul.report import (
    Finding,
    assemble_finding,
    render_executive,
    render_technical,
    validate_report,
)


def confirmed_finding() -> Finding:
    fork = {"invariant_results": {"vault_solvency": False}, "attacker_profit": 100, "protocol_loss": 100}
    j = judge(EvidenceBundle(vuln_class="reentrancy", fork_evidence=fork))
    assert j.status is JudgeStatus.CONFIRMED
    return assemble_finding("FIND-001", "reentrancy", j, ["evm://0xVault"])


def test_assemble_from_judgment():
    f = confirmed_finding()
    assert f.status == "confirmed"
    assert f.affected_assets == ["evm://0xVault"]
    assert f.evidence  # carries the judge's supporting evidence
    assert "checks-effects-interactions" in f.remediation


def test_renders_contain_key_data():
    f = confirmed_finding()
    tech = render_technical([f])
    exec_ = render_executive([f])
    assert "FIND-001" in tech and "reentrancy" in tech and "Remediation" in tech
    assert "Confirmed: 1" in exec_ and "0xVault" in exec_


def test_validator_flags_missing_evidence():
    bad = Finding(finding_id="F1", title="x", status="confirmed", vulnerability_class="reentrancy",
                  severity="high", confidence=0.9, affected_assets=["a"], evidence=[], remediation="fix")
    assert "F1:no_evidence" in validate_report([bad])


def test_validator_flags_missing_asset_and_remediation():
    bad = Finding(finding_id="F2", title="x", status="confirmed", vulnerability_class="reentrancy",
                  severity="high", confidence=0.9, affected_assets=[], evidence=["e"], remediation="")
    problems = validate_report([bad])
    assert "F2:no_affected_asset" in problems and "F2:no_remediation" in problems


def test_validator_blocks_secret_leak():
    leaky = Finding(finding_id="F3", title="x", status="confirmed", vulnerability_class="reentrancy",
                    severity="high", confidence=0.9, affected_assets=["a"],
                    evidence=["token=s3cr3t-abc"], remediation="fix")
    assert "F3:secret_leak" in validate_report([leaky], forbidden=("s3cr3t-abc",))


def test_clean_confirmed_report_passes():
    assert validate_report([confirmed_finding()], forbidden=("s3cr3t-abc",)) == []
