"""Operation layer (R2) — a bounded, authorized run over one or more targets.

Wires OperationRequest + AuthorizationEnvelope into the verification loop:
vague orders are rejected; every tool action is bounded by the envelope (a
target outside it is gated, not run); the optional strategist enriches findings
with ranked hypotheses but never drives execution.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .agents.strategist import Hypothesis, VulnerabilityStrategistAgent
from .pipeline import AssessmentInput, assess
from .report import Finding, render_executive, render_technical
from .schemas import (
    AuthorizationEnvelope,
    ImpactBudget,
    OperationRequest,
    validate_operation_request,
)
from .state.event_log import EventKind, EventLog
from .tools.adapters.evm.adapters import RawProvider


@dataclass
class OperationOutcome:
    valid: bool
    problems: list[str]
    findings: list[Finding] = field(default_factory=list)
    hypotheses: list[Hypothesis] = field(default_factory=list)
    reports: dict[str, str] = field(default_factory=dict)
    events: int = 0
    safety_hold: bool = False
    hold_reason: str = ""


def _measured_impact(evidence: dict) -> dict[str, int]:
    """On-chain value moved = the larger of attacker gain / protocol loss."""
    moved = max(int(evidence.get("attacker_profit", 0) or 0), int(evidence.get("protocol_loss", 0) or 0))
    return {"max_onchain_value_moved": moved}


def run_operation(
    request: OperationRequest,
    envelope: AuthorizationEnvelope,
    targets: list[AssessmentInput],
    *,
    log: EventLog,
    key: bytes,
    slither_provider: RawProvider,
    sim_provider: RawProvider | None = None,
    strategist: VulnerabilityStrategistAgent | None = None,
    budget: ImpactBudget | None = None,
) -> OperationOutcome:
    ok, problems = validate_operation_request(request)
    if not ok:
        return OperationOutcome(valid=False, problems=problems)

    all_findings: list[Finding] = []
    all_hyps: list[Hypothesis] = []
    events = 0
    remaining = budget
    safety_hold = False
    hold_reason = ""

    for i, t in enumerate(targets):
        op_id = f"{request.operation_id}-{i}"
        rep = assess(
            t, log=log, key=key,
            slither_provider=slither_provider, sim_provider=sim_provider,
            envelope=envelope, remaining_budget=remaining, operation_id=op_id,
        )
        all_findings += rep.findings
        events += len(log.events(op_id))

        if strategist is not None and rep.static is not None and rep.static.executed and rep.static.result:
            all_hyps += strategist.hypotheses(
                target=t.target, static_findings=rep.static.result["findings"]
            )

        # Post-execution: measure actual impact, deduct, hold on overrun (INV-16).
        if rep.sim is not None and rep.sim.executed and rep.sim.result:
            measured = _measured_impact(rep.sim.result["evidence"])
            predicted = t.predicted_impact or {}
            overrun = [k for k, v in measured.items() if v > int(predicted.get(k, 0))]
            if remaining is not None:
                remaining = remaining.remaining_after(measured)
            if overrun:
                safety_hold = True
                hold_reason = "actual impact exceeded prediction: " + ",".join(
                    f"{k}={measured[k]}>{int(predicted.get(k, 0))}" for k in overrun
                )
                log.append(op_id, EventKind.EMERGENCY_STOP,
                           {"reason": "impact_overrun", "detail": hold_reason})
                events += 1
                break   # pause the operation; do not proceed to further targets

    reports = {
        "technical": render_technical(all_findings),
        "executive": render_executive(all_findings),
    }
    return OperationOutcome(
        valid=True, problems=[], findings=all_findings,
        hypotheses=all_hyps, reports=reports, events=events,
        safety_hold=safety_hold, hold_reason=hold_reason,
    )
