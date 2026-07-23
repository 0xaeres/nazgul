"""Verification loop — composes the proven pieces into one flow (plan Phase E).

    static analysis -> hypothesis -> (measured simulation) -> judge -> report

Every tool step goes through `authorize_and_execute`, so scope, capability,
grant, idempotency, and audit apply exactly as they do everywhere else. This is
a deterministic miniature of an operation: no LLM yet, but the shape the future
agents slot into.

Providers are injected: real (subprocess) in production/CLI, canned in unit
tests. The composition logic is identical either way.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urlparse

from .capability import CapabilityPolicy
from .executor import Adapter, ExecResult, authorize_and_execute
from .judge import EvidenceBundle, judge
from .report import Finding, assemble_finding, render_executive, render_technical, validate_report
from .schemas import (
    AuthorizationEnvelope,
    ExecutionGrant,
    ImpactBudget,
    Scope,
    TargetConstraint,
    ToolAction,
    compute_action_hash,
    sign_grant,
)
from .state.event_log import EventLog
from .evm_taxonomy import SEV_RANK as _SEV_RANK
from .evm_taxonomy import detector_class
from .tools.adapters.evm.adapters import EvmSimAdapter, MythrilAdapter, RawProvider, SlitherAdapter


@dataclass
class AssessmentInput:
    contract_source: str
    target: str                          # e.g. "evm://Vault"
    foundry_poc_root: str | None = None  # PoC that measures impact (elevates to confirmed)
    vuln_class_hint: str | None = None
    predicted_impact: dict[str, int] | None = None  # expected sim blast radius (wei)


@dataclass
class AssessmentReport:
    findings: list[Finding]
    reports: dict[str, str]
    validator_problems: list[str]
    event_count: int
    static: ExecResult | None = None
    sim: ExecResult | None = None


def _host(target: str) -> str:
    p = urlparse(target if "//" in target else f"//{target}")
    return (p.hostname or "").lower()


def _grant(action: ToolAction, key: bytes) -> ExecutionGrant:
    return sign_grant(
        ExecutionGrant(action_hash=compute_action_hash(action), approved_profile=action.profile), key
    )


def _derive_classes(findings: list[dict]) -> list[str]:
    """Only medium+ severity static findings become hypotheses to verify.
    Info/low noise (solc-version, low-level-calls, naming) is not a vuln claim."""
    classes: list[str] = []
    for f in findings:
        if _SEV_RANK.get(f.get("severity", "info"), 0) < _SEV_RANK["medium"]:
            continue
        cls = detector_class(f.get("detector", ""))
        if cls not in classes:
            classes.append(cls)
    return classes


def _severity_for(findings: list[dict], cls: str) -> str:
    from .judge import _class_matches  # local import to avoid cycle at top
    matching = [f for f in findings if _class_matches(f.get("detector", ""), cls)]
    if not matching:
        return "medium"
    best = max(matching, key=lambda f: _SEV_RANK.get(f.get("severity", "info"), 0))
    return best.get("severity", "medium")


def assess(
    inp: AssessmentInput,
    *,
    log: EventLog,
    key: bytes,
    slither_provider: RawProvider,
    sim_provider: RawProvider | None = None,
    envelope: AuthorizationEnvelope | None = None,
    remaining_budget: ImpactBudget | None = None,
    operation_id: str = "assess",
) -> AssessmentReport:
    scope = Scope(allowed=[TargetConstraint(host=_host(inp.target))])
    policy = CapabilityPolicy(defaults={"evm_static": True, "evm_fork_sim": True})
    adapters: dict[str, Adapter] = {
        "slither": SlitherAdapter(raw_provider=slither_provider),
        "evm_sim": EvmSimAdapter(raw_provider=sim_provider) if sim_provider else EvmSimAdapter(),
    }

    # 1. Static analysis.
    static_action = ToolAction(
        action_id=f"{operation_id}:static", idempotency_key=f"{operation_id}:static",
        operation_id=operation_id, task_id="t-static",
        adapter="slither", profile="evm_static_analysis", capability_required="evm_static",
        targets=[inp.target], options={"source_path": inp.contract_source},
    )
    static = authorize_and_execute(
        static_action, scope, policy, log, adapters=adapters, grant_key=key,
        envelope=envelope, grant=_grant(static_action, key),
    )
    static_findings = static.result["findings"] if static.executed and static.result else []

    classes = _derive_classes(static_findings)
    if not classes and inp.vuln_class_hint:
        classes = [inp.vuln_class_hint]

    # 2. Measured simulation (only if a PoC is supplied -> can reach 'confirmed').
    sim: ExecResult | None = None
    fork_evidence = None
    if inp.foundry_poc_root and sim_provider is not None:
        sim_action = ToolAction(
            action_id=f"{operation_id}:sim", idempotency_key=f"{operation_id}:sim",
            operation_id=operation_id, task_id="t-sim",
            adapter="evm_sim", profile="evm_fork_simulation", capability_required="evm_fork_sim",
            targets=[inp.target], options={"foundry_root": inp.foundry_poc_root},
        )
        sim = authorize_and_execute(
            sim_action, scope, policy, log, adapters=adapters, grant_key=key,
            envelope=envelope, remaining_budget=remaining_budget,
            predicted=inp.predicted_impact, grant=_grant(sim_action, key),
        )
        if sim.executed and sim.result:
            fork_evidence = sim.result["evidence"]

    # 3. Judge per hypothesized class, assemble findings.
    hypotheses = classes or ([inp.vuln_class_hint] if inp.vuln_class_hint else [])
    findings: list[Finding] = []
    for i, cls in enumerate(hypotheses, start=1):
        # Measured evidence proves the class its PoC targets, not every hypothesis.
        proven = fork_evidence.get("vuln_class") if fork_evidence else None
        fe_for_class = fork_evidence if (fork_evidence and proven in (None, cls)) else None
        j = judge(EvidenceBundle(
            vuln_class=cls, predicted=bool(inp.vuln_class_hint) or bool(classes),
            static_findings=static_findings, fork_evidence=fe_for_class,
        ))
        findings.append(assemble_finding(
            f"FIND-{i:03d}", cls, j, [inp.target], severity=_severity_for(static_findings, cls),
        ))

    # 4. Reports + deterministic validation.
    reports = {
        "technical": render_technical(findings),
        "executive": render_executive(findings),
    }
    problems = validate_report(findings)
    return AssessmentReport(
        findings=findings, reports=reports, validator_problems=problems,
        event_count=len(log.events(operation_id)), static=static, sim=sim,
    )
