"""Finding register + report rendering + deterministic validator (plan Phase J / 1C).

Findings are assembled from EvidenceJudge output (never from a proposer's raw
claim). Two views are rendered — technical and executive. The validator is
deterministic: a report cannot ship if a confirmed/likely finding lacks
evidence or an affected asset, if remediation is missing on a confirmed item,
or if a forbidden secret string leaks into the text.
"""

from __future__ import annotations

from collections import Counter

from pydantic import BaseModel, Field

from .judge import Judgment

_SEV_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}
_STATUS_RANK = {"confirmed": 3, "likely": 2, "inconclusive": 1, "rejected": 0}

_REMEDIATION = {
    "reentrancy": "Apply checks-effects-interactions (update state before external calls) "
                  "or a reentrancy guard.",
    "access-control": "Restrict privileged functions to authorized roles; use msg.sender (not "
                      "tx.origin) and explicit access checks.",
    "arbitrary-send": "Never send funds to a caller-supplied address without authorization; "
                      "restrict recipients and callers.",
    "delegatecall": "Never delegatecall to a caller-supplied address; delegate only to a fixed, "
                    "trusted implementation.",
    "unchecked-call": "Check the boolean return of every low-level call/send and revert on failure.",
    "uninitialized": "Initialize all state variables (e.g. in the constructor) before use.",
    "bad-randomness": "Do not derive randomness from block properties; use a VRF or commit-reveal.",
    "oracle": "Validate oracle freshness and confidence; reject stale or unchecked prices.",
    "upgradeability": "Protect initializers/upgrade paths; guard the implementation and storage layout.",
    "arithmetic": "Order operations to avoid precision loss; avoid strict equality on balances.",
    "weak-time": "Do not use block.timestamp for critical logic or randomness.",
    "idor": "Enforce object-level authorization: check the caller owns the referenced object.",
}


class Finding(BaseModel):
    finding_id: str
    title: str
    status: str                                  # JudgeStatus value
    vulnerability_class: str
    severity: str
    confidence: float
    affected_assets: list[str] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)   # descriptors/ids, not raw content
    remediation: str = ""
    reasoning: str = ""
    sources: list[str] = Field(default_factory=list)    # tools that flagged this class


def assemble_finding(
    finding_id: str,
    vuln_class: str,
    judgment: Judgment,
    affected_assets: list[str],
    severity: str = "high",
    sources: list[str] | None = None,
) -> Finding:
    return Finding(
        finding_id=finding_id,
        title=f"{vuln_class.replace('-', ' ').title()} ({judgment.status.value})",
        status=judgment.status.value,
        vulnerability_class=vuln_class,
        severity=severity,
        confidence=judgment.confidence,
        affected_assets=list(affected_assets),
        evidence=list(judgment.supporting),
        remediation=_REMEDIATION.get(vuln_class.lower(), ""),
        reasoning=judgment.reasoning,
        sources=list(sources or []),
    )


def render_technical(findings: list[Finding]) -> str:
    out = ["# Technical Findings", ""]
    ordered = sorted(
        findings,
        key=lambda f: (-_STATUS_RANK.get(f.status, 0), -_SEV_RANK.get(f.severity, 0)),
    )
    for f in ordered:
        out += [
            f"## {f.finding_id}: {f.title}",
            f"- Status: {f.status} (confidence {f.confidence:.2f})",
            f"- Class: {f.vulnerability_class} | Severity: {f.severity}",
            f"- Detected by: {', '.join(f.sources) or 'n/a'}",
            f"- Affected: {', '.join(f.affected_assets) or 'n/a'}",
            f"- Evidence: {', '.join(f.evidence) or 'n/a'}",
            f"- Root cause: {f.reasoning or 'n/a'}",
            f"- Remediation: {f.remediation or 'n/a'}",
            "",
        ]
    return "\n".join(out)


def render_executive(findings: list[Finding]) -> str:
    confirmed = [f for f in findings if f.status == "confirmed"]
    likely = [f for f in findings if f.status == "likely"]
    counts = Counter(f.severity for f in confirmed)
    lines = [
        "# Executive Summary",
        "",
        f"Confirmed: {len(confirmed)} | Likely: {len(likely)} | Total assessed: {len(findings)}",
        "Confirmed by severity: "
        + (", ".join(f"{k}:{v}" for k, v in sorted(counts.items(), key=lambda kv: -_SEV_RANK.get(kv[0], 0))) or "none"),
        "",
    ]
    if confirmed:
        lines.append("## Top confirmed exposures")
        for f in sorted(confirmed, key=lambda x: -_SEV_RANK.get(x.severity, 0)):
            asset = ", ".join(f.affected_assets) or "n/a"
            lines.append(f"- {f.title} on {asset} — {f.remediation or 'remediation pending'}")
    else:
        lines.append("No confirmed exposures. See the technical view for likely/inconclusive items.")
    return "\n".join(lines)


def validate_report(findings: list[Finding], forbidden: tuple[str, ...] = ()) -> list[str]:
    """Deterministic gate before a report ships (plan 1C)."""
    problems: list[str] = []
    for f in findings:
        strong = f.status in ("confirmed", "likely")
        if strong and not f.evidence:
            problems.append(f"{f.finding_id}:no_evidence")
        if strong and not f.affected_assets:
            problems.append(f"{f.finding_id}:no_affected_asset")
        if f.severity not in _SEV_RANK:
            problems.append(f"{f.finding_id}:bad_severity")
        if f.status == "confirmed" and not f.remediation:
            problems.append(f"{f.finding_id}:no_remediation")
        blob = " ".join([f.title, f.reasoning, *f.evidence, *f.affected_assets]).lower()
        for secret in forbidden:
            if secret and secret.lower() in blob:
                problems.append(f"{f.finding_id}:secret_leak")
    return problems
