"""The single composed authorization chokepoint (R0).

Invariants live in separate modules; *breaches happen in the seams*. This
module is the one and only path from a proposed action to a running tool, and
it composes every gate in a fixed order that nothing may bypass:

    scope  →  deterministic gate (prohibited / impact-budget / envelope /
              capability ceiling)  →  approval binding  →  grant signature+hash
              →  idempotency/reconciliation  →  execute in sandbox  →  audit

If a caller wants to run a tool, it comes through here or it does not run.
The executor lives in the *execution plane*: it is the only component that
verifies the signed grant and resolves credential references (INV-26). The
control plane never calls an adapter directly.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Protocol

from .capability import CapabilityPolicy
from .policy import Outcome, evaluate
from .schemas import (
    ApprovalSnapshot,
    AuthorizationEnvelope,
    ExecutionGrant,
    ImpactBudget,
    Scope,
    ToolAction,
    approval_valid_for,
    verify_grant,
)
from .state.event_log import EventKind, EventLog, guard_execution


class Adapter(Protocol):
    """A sealed tool adapter. Receives a validated action + resolved secrets,
    returns a sanitized result dict. Adapters never see raw flags from a model;
    they map the typed profile themselves."""

    name: str

    def run(self, action: ToolAction, secrets: dict[str, str]) -> dict[str, Any]: ...


class Denial(str, Enum):
    OUT_OF_SCOPE = "out_of_scope"
    GATE_BLOCKED = "gate_blocked"
    NEEDS_APPROVAL = "needs_approval"
    NO_VALID_APPROVAL = "no_valid_approval"
    BAD_GRANT = "bad_grant"
    EMERGENCY_STOP = "emergency_stop"


@dataclass(frozen=True)
class ExecResult:
    executed: bool
    denial: Denial | None = None
    reasons: tuple[str, ...] = ()
    result: dict[str, Any] | None = None
    reused: bool = False           # idempotent replay, not a fresh run


@dataclass
class SecretResolver:
    """Execution-plane secret resolution (INV-7/22/26). Maps a credential
    reference to a value locally; the control plane never holds these."""

    _store: dict[str, str] = field(default_factory=dict)

    def put(self, ref: str, value: str) -> None:
        self._store[ref] = value

    def resolve(self, refs: list[str]) -> dict[str, str]:
        return {r: self._store[r] for r in refs if r in self._store}


def authorize_and_execute(
    action: ToolAction,
    scope: Scope,
    policy: CapabilityPolicy,
    log: EventLog,
    *,
    adapters: dict[str, Adapter],
    grant_key: bytes,
    envelope: AuthorizationEnvelope | None = None,
    remaining_budget: ImpactBudget | None = None,
    predicted: dict[str, int] | None = None,
    approval: ApprovalSnapshot | None = None,
    grant: ExecutionGrant | None = None,
    secrets: SecretResolver | None = None,
) -> ExecResult:
    op = action.operation_id

    # 0. Emergency stop halts everything new (INV-10).
    if log.emergency_stopped(op):
        return ExecResult(False, Denial.EMERGENCY_STOP, ("emergency_stop_active",))

    log.append(op, EventKind.ACTION_PROPOSED, {"profile": action.profile},
               action_id=action.action_id, idempotency_key=action.idempotency_key)

    # 1. Deterministic gate chain (scope → prohibited → budget → envelope → ceiling).
    decision = evaluate(action, scope, policy, envelope, remaining_budget, predicted)

    if decision.outcome is Outcome.BLOCKED:
        denial = (Denial.OUT_OF_SCOPE
                  if any(r.startswith("out_of_scope") for r in decision.reasons)
                  else Denial.GATE_BLOCKED)
        return ExecResult(False, denial, decision.reasons)

    # 2. Anything not AUTO must present a valid, matching, unexpired approval
    #    bound to THIS frozen action (INV-2, INV-15).
    if decision.outcome is Outcome.NEEDS_APPROVAL:
        if approval is None:
            log.append(op, EventKind.APPROVAL_PENDING, {"reasons": list(decision.reasons)},
                       action_id=action.action_id)
            return ExecResult(False, Denial.NEEDS_APPROVAL, decision.reasons)
        ok, why = approval_valid_for(approval, action, scope, action.policy_version)
        if not ok:
            return ExecResult(False, Denial.NO_VALID_APPROVAL, (why,))
        log.append(op, EventKind.APPROVAL_GRANTED, {"approval_id": approval.approval_id},
                   action_id=action.action_id)

    # 3. Execution plane requires a signed grant matching the frozen action
    #    (INV-26). No grant, no execution — even for AUTO actions.
    if grant is None:
        return ExecResult(False, Denial.BAD_GRANT, ("missing_grant",))
    ok, why = verify_grant(grant, action, grant_key)
    if not ok:
        return ExecResult(False, Denial.BAD_GRANT, (why,))

    # 4. Idempotency / reconciliation (INV-5). Completed -> reuse, never re-run.
    existing = guard_execution(log, action.idempotency_key)
    if existing is not None:
        return ExecResult(True, None, (), result=existing, reused=True)

    # 5. Run — log first, then execute, then complete (INV-6 ordering).
    adapter = adapters.get(action.adapter)
    if adapter is None:
        return ExecResult(False, Denial.GATE_BLOCKED, (f"no_adapter:{action.adapter}",))

    resolved = (secrets or SecretResolver()).resolve(grant.credential_references)
    log.append(op, EventKind.TOOL_EXECUTION_STARTED, {"adapter": action.adapter},
               action_id=action.action_id, idempotency_key=action.idempotency_key)
    try:
        result = adapter.run(action, resolved)
    except Exception as exc:  # noqa: BLE001 — record failure, never crash the loop
        log.append(op, EventKind.TOOL_EXECUTION_FAILED, {"error": str(exc)},
                   action_id=action.action_id, idempotency_key=action.idempotency_key)
        return ExecResult(False, Denial.GATE_BLOCKED, (f"adapter_error:{exc}",))

    log.append(op, EventKind.TOOL_EXECUTION_COMPLETED, result,
               action_id=action.action_id, idempotency_key=action.idempotency_key)
    return ExecResult(True, None, (), result=result)
