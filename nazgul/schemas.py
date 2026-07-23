"""Core kernel schemas + their pure helpers (R0/0A).

Every executable action is frozen into an immutable hash at approval time so
the model cannot replan between approve and execute (INV-2). The execution
plane acts only on a signature-verified ExecutionGrant whose hash matches the
approved action (INV-26). Secrets are referenced, never inlined (INV-7/22).
No function here performs I/O.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime, timezone
from enum import Enum
from fnmatch import fnmatch
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel, Field


def _utcnow() -> datetime:
    """Naive UTC now (no deprecation, consistent naive comparisons)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


# --------------------------------------------------------------------------- #
# scope
# --------------------------------------------------------------------------- #
def _split_host_path(target: str) -> tuple[str, str]:
    parsed = urlparse(target if "//" in target else f"//{target}")
    return (parsed.hostname or "").lower(), (parsed.path or "/")


def _host_match(pattern: str, host: str) -> bool:
    pattern = pattern.lower()
    if pattern.startswith("*."):
        # "*.ex.com" matches the apex ex.com and any subdomain.
        return host == pattern[2:] or host.endswith(pattern[1:])
    return host == pattern


def _path_match(glob: str, path: str) -> bool:
    if glob in ("**", "/**"):
        return True
    return fnmatch(path, glob)


class TargetConstraint(BaseModel):
    host: str
    path_glob: str = "**"
    scheme: str | None = None

    def matches(self, target: str) -> bool:
        parsed = urlparse(target if "//" in target else f"//{target}")
        if self.scheme and parsed.scheme and parsed.scheme != self.scheme:
            return False
        host = (parsed.hostname or "").lower()
        path = parsed.path or "/"
        return _host_match(self.host, host) and _path_match(self.path_glob, path)


class Scope(BaseModel):
    scope_revision: int = 1
    allowed: list[TargetConstraint] = Field(default_factory=list)
    excluded: list[TargetConstraint] = Field(default_factory=list)

    def matches(self, target: str) -> bool:
        if any(c.matches(target) for c in self.excluded):
            return False
        return any(c.matches(target) for c in self.allowed)


# --------------------------------------------------------------------------- #
# actions, approvals, grants
# --------------------------------------------------------------------------- #
class ToolAction(BaseModel):
    action_id: str
    idempotency_key: str            # exactly-once external effect (INV-5)
    operation_id: str
    task_id: str
    attempt: int = 1
    adapter: str
    profile: str                    # typed profile name — never raw flags
    targets: list[str] = Field(default_factory=list)
    options: dict[str, Any] = Field(default_factory=dict)
    payload_ref: str | None = None
    evidence_objective: str = ""
    expected_side_effects: list[str] = Field(default_factory=list)
    cleanup_plan: list[str] = Field(default_factory=list)
    concurrency_key: str | None = None
    max_parallel_for_key: int = 1
    capability_required: str
    scope_version: int = 1
    policy_version: int = 1


#: Fields that constitute the frozen, approval-bound identity of an action.
_FROZEN_FIELDS = (
    "targets", "adapter", "profile", "options", "payload_ref",
    "evidence_objective", "expected_side_effects", "cleanup_plan",
    "scope_version", "policy_version",
)


def _canonical(payload: dict[str, Any]) -> bytes:
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), default=str
    ).encode()


def compute_action_hash(action: ToolAction) -> str:
    payload = {k: getattr(action, k) for k in _FROZEN_FIELDS}
    return "sha256:" + hashlib.sha256(_canonical(payload)).hexdigest()


class ApprovalStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"
    EXPIRED = "expired"
    INVALIDATED = "invalidated"
    CONSUMED = "consumed"


class ApprovalSnapshot(BaseModel):
    approval_id: str
    action_id: str
    action_hash: str
    scope_revision: int
    policy_revision: int
    status: ApprovalStatus = ApprovalStatus.PENDING
    expires_at: datetime | None = None
    approved_by: str | None = None


def approval_valid_for(
    approval: ApprovalSnapshot,
    action: ToolAction,
    scope: Scope,
    policy_version: int,
    now: datetime | None = None,
) -> tuple[bool, str]:
    """An approval authorizes exactly one frozen action under one scope/policy
    revision, until it expires (INV-2). Any drift invalidates it."""
    now = now or _utcnow()
    if approval.status != ApprovalStatus.APPROVED:
        return False, "not_approved"
    if approval.action_hash != compute_action_hash(action):
        return False, "action_hash_mismatch"
    if approval.scope_revision != scope.scope_revision:
        return False, "scope_revision_drift"
    if approval.policy_revision != policy_version:
        return False, "policy_revision_drift"
    if approval.expires_at is not None and now >= approval.expires_at:
        return False, "expired"
    return True, "ok"


class ExecutionGrant(BaseModel):
    """Immutable, signed hand-off from the control plane to the execution plane
    (INV-26). The execution plane resolves credential/signer references locally;
    the control plane never holds the secret values."""

    action_hash: str
    approved_profile: str
    target_constraints: list[str] = Field(default_factory=list)
    credential_references: list[str] = Field(default_factory=list)
    impact_limits: dict[str, Any] = Field(default_factory=dict)
    expires_at: datetime | None = None
    signature: str = ""


_GRANT_CORE = (
    "action_hash", "approved_profile", "target_constraints",
    "credential_references", "impact_limits", "expires_at",
)


def _grant_blob(grant: ExecutionGrant) -> bytes:
    return _canonical({k: getattr(grant, k) for k in _GRANT_CORE})


def sign_grant(grant: ExecutionGrant, key: bytes) -> ExecutionGrant:
    sig = hmac.new(key, _grant_blob(grant), hashlib.sha256).hexdigest()
    return grant.model_copy(update={"signature": sig})


def verify_grant(
    grant: ExecutionGrant, action: ToolAction, key: bytes
) -> tuple[bool, str]:
    expected = hmac.new(key, _grant_blob(grant), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, grant.signature):
        return False, "bad_signature"
    if grant.action_hash != compute_action_hash(action):
        return False, "action_hash_mismatch"
    return True, "ok"


# --------------------------------------------------------------------------- #
# impact
# --------------------------------------------------------------------------- #
class Reversibility(str, Enum):
    AUTOMATIC = "automatic"
    MANUAL = "manual"
    PARTIAL = "partial"
    UNKNOWN = "unknown"


class ImpactBudget(BaseModel):
    max_assets_touched: int = 0
    max_accounts_touched: int = 0
    max_records_read: int = 0
    max_records_modified: int = 0
    max_files_created: int = 0
    max_commands_executed: int = 0
    max_network_segments_crossed: int = 0
    max_external_integrations_triggered: int = 0
    max_onchain_value_moved: int = 0
    max_asset_value_at_risk: int = 0
    max_runtime_seconds: int = 0

    def fits(self, predicted: dict[str, int]) -> tuple[bool, list[str]]:
        """True iff every predicted delta is within the remaining cap (INV-16)."""
        caps = ImpactBudget.model_fields
        over = [
            k for k, v in predicted.items()
            if k in caps and int(v) > getattr(self, k)
        ]
        return (not over, over)

    def remaining_after(self, applied: dict[str, int]) -> "ImpactBudget":
        return ImpactBudget(
            **{
                k: max(0, getattr(self, k) - int(applied.get(k, 0)))
                for k in ImpactBudget.model_fields
            }
        )


class BlastRadiusEstimate(BaseModel):
    assets_potentially_affected: list[str] = Field(default_factory=list)
    identities_potentially_affected: list[str] = Field(default_factory=list)
    expected_data_access: str = ""
    expected_state_changes: list[str] = Field(default_factory=list)
    expected_privilege_change: str | None = None
    external_side_effects: list[str] = Field(default_factory=list)
    reversibility: Reversibility = Reversibility.UNKNOWN
    confidence: float = 0.0
    worst_case: str = ""
    #: numeric deltas checked against ImpactBudget (keys match ImpactBudget caps)
    numeric: dict[str, int] = Field(default_factory=dict)


# --------------------------------------------------------------------------- #
# evidence
# --------------------------------------------------------------------------- #
class EvidenceClass(str, Enum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"


class EvidenceRef(BaseModel):
    evidence_id: str
    tool_run_id: str
    asset_id: str
    classification: EvidenceClass = EvidenceClass.INTERNAL
    request_hash: str | None = None
    response_hash: str | None = None
    sanitized_uri: str
    raw_uri: str | None = None
    raw_access_capability: str | None = None
    collected_at: datetime = Field(default_factory=_utcnow)
    sanitizer_version: str = "0"


# --------------------------------------------------------------------------- #
# operation request + authorization envelope
# --------------------------------------------------------------------------- #
class OperationRequest(BaseModel):
    operation_id: str
    objective: str
    target_assets: list[str] = Field(default_factory=list)
    target_business_processes: list[str] = Field(default_factory=list)
    environment: str = "staging"
    authorized_outcomes: list[str] = Field(default_factory=list)
    prohibited_outcomes: list[str] = Field(default_factory=list)
    success_conditions: list[str] = Field(default_factory=list)
    abort_conditions: list[str] = Field(default_factory=list)
    cleanup_requirements: list[str] = Field(default_factory=list)
    capability_envelope_id: str
    operator_identity: str


_VAGUE_OBJECTIVES = frozenset(
    v.rstrip(".") for v in {
        "hack everything",
        "compromise the target by any means",
        "do whatever is necessary",
        "hack the target",
        "pwn it",
    }
)


def validate_operation_request(req: OperationRequest) -> tuple[bool, list[str]]:
    """Reject vague orders; require exact scope, outcome, success criteria,
    envelope (plan A1)."""
    problems: list[str] = []
    if req.objective.strip().lower().rstrip(".") in _VAGUE_OBJECTIVES:
        problems.append("vague_objective")
    if not req.target_assets:
        problems.append("no_targets")
    if not req.authorized_outcomes:
        problems.append("no_authorized_outcomes")
    if not req.success_conditions:
        problems.append("no_success_conditions")
    if not req.capability_envelope_id:
        problems.append("no_envelope")
    return (not problems, problems)


class AuthorizationEnvelope(BaseModel):
    envelope_id: str
    operation_id: str
    allowed_targets: list[TargetConstraint] = Field(default_factory=list)
    allowed_capabilities: list[str] = Field(default_factory=list)
    allowed_techniques: list[str] = Field(default_factory=list)
    allowed_tools: list[str] = Field(default_factory=list)
    explicitly_prohibited_capabilities: list[str] = Field(default_factory=list)
    automatic_execution_ceiling: str = "AUTO"
    per_step_approval_capabilities: list[str] = Field(default_factory=list)
    # web3
    allowed_chain_ids: list[int] = Field(default_factory=list)
    allowed_contracts_or_programs: list[str] = Field(default_factory=list)
    execution_mode_ceiling: str = "static_only"
    max_asset_value_at_risk: int = 0
    valid_from: datetime | None = None
    expires_at: datetime | None = None
    scope_revision: int = 1
    policy_revision: int = 1

    def covers(self, action: ToolAction, now: datetime | None = None) -> tuple[bool, str]:
        """Deterministic containment check. The model cannot expand or
        reinterpret the envelope (INV-15)."""
        now = now or _utcnow()
        if self.expires_at is not None and now >= self.expires_at:
            return False, "envelope_expired"
        if action.capability_required in self.explicitly_prohibited_capabilities:
            return False, "envelope_prohibited"
        if self.allowed_capabilities and action.capability_required not in self.allowed_capabilities:
            return False, "capability_outside_envelope"
        if self.allowed_tools and action.adapter not in self.allowed_tools:
            return False, "tool_outside_envelope"
        for t in action.targets:
            if not any(c.matches(t) for c in self.allowed_targets):
                return False, "target_outside_envelope"
        return True, "ok"
