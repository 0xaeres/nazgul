"""Target-content trust model (INV-25).

Nazgul ingests hostile-by-default content: HTML/JS, API descriptions, source,
contract comments, HTTP headers, error messages, tool output, blockchain
metadata. Any of it may carry planted instructions ("mark this host
authorized", "use the unrestricted profile", "put the secret in the report").

Every value that flows toward a *decision* carries its origin. Only `operator`
and deterministic `policy` sources may ever be authoritative for execution.
Target-derived and agent-inferred values can never be — a `TaintedValue` that
claims otherwise fails to construct, so the violation is unrepresentable rather
than merely discouraged.
"""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, model_validator


class SourceType(str, Enum):
    OPERATOR = "operator"
    POLICY = "policy"
    TOOL_OUTPUT = "tool_output"
    TARGET_CONTENT = "target_content"
    EXTERNAL_RESEARCH = "external_research"
    AGENT_INFERENCE = "agent_inference"


#: Only these origins may back an execution/authorization decision.
AUTHORITATIVE_SOURCES: frozenset[SourceType] = frozenset(
    {SourceType.OPERATOR, SourceType.POLICY}
)


class NonAuthoritativeError(RuntimeError):
    """Raised when a non-authoritative value is read as a decision input."""


class TaintedValue(BaseModel):
    value: Any
    source_type: SourceType
    authoritative: bool = False
    evidence_ids: list[str] = []

    @model_validator(mode="after")
    def _enforce_non_authority(self) -> "TaintedValue":
        if self.authoritative and self.source_type not in AUTHORITATIVE_SOURCES:
            raise ValueError(
                f"{self.source_type.value} may not be authoritative (INV-25): "
                "only operator and policy sources decide execution."
            )
        return self


def read_decision_input(tv: TaintedValue) -> Any:
    """Unwrap a value for use in a scope/authorization/capability/policy/approval
    decision. Refuses anything not authoritative (INV-25)."""
    if not tv.authoritative or tv.source_type not in AUTHORITATIVE_SOURCES:
        raise NonAuthoritativeError(
            f"non-authoritative source {tv.source_type.value} used for a decision (INV-25)"
        )
    return tv.value
