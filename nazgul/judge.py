"""EvidenceJudge — deterministic core (plan Phase E3 / independent judging).

The agent that proposes a hypothesis must never be the one that confirms it.
This module takes ONLY evidence (never the proposer's verdict) and rules the
outcome. It is the deterministic first cut the future LLM EvidenceJudgeAgent
will wrap; the confirm/reject thresholds stay here, in code.

Faithful to the SufficiencyPolicy thresholds:
  - confirmed  : measured impact — a broken invariant AND attacker profit > 0
                 on a fork (reproducible, no contradicting evidence).
  - likely     : strong signal (high-severity static finding, or partial fork
                 impact) but exploitability not yet proven.
  - inconclusive: weak/low-confidence signal; needs a stronger check.
  - rejected   : a bug was predicted but the expected evidence is absent.

Static analysis alone never yields `confirmed` — a smell is not an exploit.
"""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, Field

from .evm_taxonomy import detector_class


class JudgeStatus(str, Enum):
    CONFIRMED = "confirmed"
    LIKELY = "likely"
    INCONCLUSIVE = "inconclusive"
    REJECTED = "rejected"


class EvidenceBundle(BaseModel):
    vuln_class: str                                   # e.g. "reentrancy"
    predicted: bool = True                            # hypothesis predicted a bug
    static_findings: list[dict] = Field(default_factory=list)   # EvmFinding dumps
    fork_evidence: dict | None = None                 # EvmEvidence dump (measured)


class Judgment(BaseModel):
    status: JudgeStatus
    confidence: float
    supporting: list[str] = Field(default_factory=list)
    contradicting: list[str] = Field(default_factory=list)
    additional_check_required: bool = False
    reasoning: str = ""


_SEV_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}
_CONF_RANK = {"high": 3, "medium": 2, "low": 1, "": 0}


def _class_matches(detector: str, vuln_class: str) -> bool:
    return detector_class(detector) == vuln_class


def judge(bundle: EvidenceBundle) -> Judgment:
    supporting: list[str] = []
    contradicting: list[str] = []

    # 1. Measured on-chain impact is the strongest evidence.
    fe = bundle.fork_evidence
    if fe:
        broken = [k for k, v in (fe.get("invariant_results") or {}).items() if v is False]
        profit = int(fe.get("attacker_profit", 0) or 0)
        loss = int(fe.get("protocol_loss", 0) or 0)
        if broken:
            supporting.append("invariants_broken:" + ",".join(broken))
        if profit > 0:
            supporting.append(f"attacker_profit:{profit}")
        if loss > 0:
            supporting.append(f"protocol_loss:{loss}")

        # A security invariant measured false from chain state IS the impact —
        # destruction, fund-lock and takeover have no attacker profit yet are
        # unambiguous measured violations. Static analysis never reaches here;
        # only a PoC that read post-exploit chain state does.
        if broken:
            return Judgment(
                status=JudgeStatus.CONFIRMED, confidence=0.95, supporting=supporting,
                reasoning=(
                    "Measured on-chain: security invariant(s) violated ("
                    + ", ".join(broken) + "), read from chain state after the exploit."
                ),
            )
        # Value moved but no invariant was asserted -> exploit path incomplete.
        if profit > 0 or loss > 0:
            return Judgment(
                status=JudgeStatus.LIKELY, confidence=0.7, supporting=supporting,
                additional_check_required=True,
                reasoning="Value moved on the fork but no violated invariant was asserted; exploit path incomplete.",
            )
        contradicting.append("fork_no_impact")

    # 2. Static findings matching the predicted class: a signal, not proof.
    matching = [f for f in bundle.static_findings if _class_matches(f.get("detector", ""), bundle.vuln_class)]
    if matching:
        sev = max(_SEV_RANK.get(f.get("severity", "info"), 0) for f in matching)
        conf = max(_CONF_RANK.get(str(f.get("confidence", "")), 0) for f in matching)
        supporting += ["static:" + d for d in sorted({f.get("detector", "") for f in matching})]
        if sev >= 3 and conf >= 2:
            return Judgment(
                status=JudgeStatus.LIKELY, confidence=0.6, supporting=supporting,
                additional_check_required=True,
                reasoning="High-severity static finding; static analysis alone cannot prove exploitability — fork/PoC needed.",
            )
        return Judgment(
            status=JudgeStatus.INCONCLUSIVE, confidence=0.35, supporting=supporting,
            additional_check_required=True,
            reasoning="Low-severity or low-confidence static signal only.",
        )

    # 3. A bug was predicted but nothing supports it.
    if bundle.predicted:
        return Judgment(
            status=JudgeStatus.REJECTED, confidence=0.8,
            contradicting=contradicting or ["expected_class_absent"],
            reasoning=f"Expected {bundle.vuln_class}; matching evidence absent (differential not observed).",
        )
    return Judgment(
        status=JudgeStatus.INCONCLUSIVE, confidence=0.3, contradicting=contradicting,
        reasoning="No prediction and no matching evidence.",
    )
