"""EvidenceJudge tests: static = at most 'likely', confirmed needs measured impact."""

from __future__ import annotations

from nazgul.judge import EvidenceBundle, JudgeStatus, judge


def static_finding(detector="reentrancy-eth", severity="high", confidence="medium"):
    return {"detector": detector, "severity": severity, "confidence": confidence}


def test_static_high_is_only_likely_not_confirmed():
    j = judge(EvidenceBundle(vuln_class="reentrancy", static_findings=[static_finding()]))
    assert j.status is JudgeStatus.LIKELY
    assert j.additional_check_required
    assert any("static:reentrancy-eth" in s for s in j.supporting)


def test_static_low_confidence_inconclusive():
    j = judge(EvidenceBundle(
        vuln_class="reentrancy",
        static_findings=[static_finding(detector="reentrancy-benign", severity="low", confidence="low")],
    ))
    assert j.status is JudgeStatus.INCONCLUSIVE


def test_predicted_but_absent_is_rejected():
    j = judge(EvidenceBundle(vuln_class="reentrancy", predicted=True, static_findings=[]))
    assert j.status is JudgeStatus.REJECTED


def test_fork_measured_impact_confirms():
    fork = {
        "invariant_results": {"vault_solvency": False},
        "attacker_profit": 100,
        "protocol_loss": 100,
    }
    j = judge(EvidenceBundle(vuln_class="reentrancy", fork_evidence=fork,
                             static_findings=[static_finding()]))
    assert j.status is JudgeStatus.CONFIRMED
    assert j.confidence >= 0.9
    assert "attacker_profit:100" in j.supporting


def test_fork_partial_impact_is_likely():
    fork = {"invariant_results": {"vault_solvency": True}, "attacker_profit": 5, "protocol_loss": 0}
    j = judge(EvidenceBundle(vuln_class="reentrancy", fork_evidence=fork))
    assert j.status is JudgeStatus.LIKELY


def test_broken_invariant_alone_confirms():
    # No attacker profit (e.g. destruction / fund-lock) but a measured on-chain
    # violation -> confirmed.
    fork = {"invariant_results": {"funds_recoverable": False}, "attacker_profit": 0, "protocol_loss": 0}
    j = judge(EvidenceBundle(vuln_class="dos", fork_evidence=fork))
    assert j.status is JudgeStatus.CONFIRMED
    assert "invariants_broken:funds_recoverable" in j.supporting


def test_loss_without_invariant_is_only_likely():
    fork = {"invariant_results": {}, "attacker_profit": 0, "protocol_loss": 7}
    j = judge(EvidenceBundle(vuln_class="unchecked-call", fork_evidence=fork))
    assert j.status is JudgeStatus.LIKELY


def test_fork_no_impact_rejects_predicted():
    fork = {"invariant_results": {"vault_solvency": True}, "attacker_profit": 0, "protocol_loss": 0}
    j = judge(EvidenceBundle(vuln_class="reentrancy", predicted=True, fork_evidence=fork, static_findings=[]))
    assert j.status is JudgeStatus.REJECTED
    assert "fork_no_impact" in j.contradicting
