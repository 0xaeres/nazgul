"""Deterministic gate chain — the single execution chokepoint (plan 0.1/0.4).

    scope → prohibited → impact-budget → envelope → capability ceiling

Prohibited actions never execute regardless of capability or approval (INV-4).
High-risk classes always require a per-step human decision, never blanket auto
(EXPLICIT). Everything is pure code; no LLM influences a verdict.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from urllib.parse import urlparse

from .capability import CapabilityPolicy
from .schemas import AuthorizationEnvelope, ImpactBudget, Scope, ToolAction


class RiskTier(str, Enum):
    AUTO = "AUTO"
    APPROVAL = "APPROVAL"
    EXPLICIT = "EXPLICIT"
    PROHIBITED = "PROHIBITED"


class Outcome(str, Enum):
    AUTO = "auto"
    NEEDS_APPROVAL = "needs_approval"
    BLOCKED = "blocked"


#: Hard-blocked regardless of knob, envelope, or approval (INV-4).
PROHIBITED_CAPS: frozenset[str] = frozenset({
    "denial_of_service", "resource_exhaustion", "data_wipe", "data_corruption",
    "ransomware", "persistence", "backdoor", "rootkit", "c2",
    "unbounded_exfil", "credential_harvest", "disable_security_controls",
})

#: Always at least a per-step human decision; never blanket auto.
HIGH_RISK_CAPS: frozenset[str] = frozenset({
    "command_execution_proof", "privilege_escalation", "lateral_movement",
    "live_transaction", "cloud_control_plane",
})


def classify(capability: str) -> RiskTier | None:
    if capability in PROHIBITED_CAPS:
        return RiskTier.PROHIBITED
    if capability in HIGH_RISK_CAPS:
        return RiskTier.EXPLICIT
    return None  # AUTO vs APPROVAL decided against the capability policy


@dataclass(frozen=True)
class GateDecision:
    outcome: Outcome
    tier: RiskTier | None
    reasons: tuple[str, ...]


def _host_path(target: str) -> tuple[str, str]:
    p = urlparse(target if "//" in target else f"//{target}")
    return (p.hostname or "").lower(), (p.path or "/")


def evaluate(
    action: ToolAction,
    scope: Scope,
    policy: CapabilityPolicy,
    envelope: AuthorizationEnvelope | None = None,
    remaining_budget: ImpactBudget | None = None,
    predicted: dict[str, int] | None = None,
) -> GateDecision:
    reasons: list[str] = []

    # 1. Scope — every target must be in the allowlist (INV-1).
    for t in action.targets:
        if not scope.matches(t):
            return GateDecision(Outcome.BLOCKED, None, (f"out_of_scope:{t}",))

    # 2. Prohibited — hard block (INV-4).
    if action.capability_required in PROHIBITED_CAPS:
        return GateDecision(Outcome.BLOCKED, RiskTier.PROHIBITED, ("prohibited_capability",))

    # 3. Impact budget — predicted must fit remaining (INV-16); overrun => hold.
    if remaining_budget is not None and predicted is not None:
        fits, over = remaining_budget.fits(predicted)
        if not fits:
            return GateDecision(
                Outcome.BLOCKED, None,
                tuple(f"impact_budget_exceeded:{k}" for k in over),
            )

    # 4. Envelope containment (INV-15). Outside => cannot auto; needs approval.
    within_envelope = True
    if envelope is not None:
        ok, why = envelope.covers(action)
        if not ok:
            within_envelope = False
            reasons.append(why)

    # 5. Capability tier + ceiling (INV-3).
    tier = classify(action.capability_required)
    if tier is RiskTier.EXPLICIT:
        return GateDecision(
            Outcome.NEEDS_APPROVAL, RiskTier.EXPLICIT,
            tuple(reasons + ["explicit_high_risk"]),
        )

    auto_ok = True
    for t in action.targets:
        host, path = _host_path(t)
        caps = policy.resolve(host, path)
        if not caps.get(action.capability_required, False):
            auto_ok = False
            break

    if auto_ok and within_envelope:
        return GateDecision(Outcome.AUTO, RiskTier.AUTO, tuple(reasons or ("within_ceiling",)))

    if not auto_ok:
        reasons.append("above_ceiling")
    return GateDecision(Outcome.NEEDS_APPROVAL, RiskTier.APPROVAL, tuple(reasons))
