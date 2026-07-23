"""Target-specific capability policy (plan 0.2 / must-fix #4).

Autonomy is a capability set, not a coarse knob: risk follows action
*semantics*, not where code came from. A UI slider resolves to this. Policy
resolution is deterministic and target+route aware — `safe_scanning` may be
enabled on staging yet stripped on a payments route.
"""

from __future__ import annotations

from fnmatch import fnmatch

from pydantic import BaseModel, Field

#: Auto-executable capability tokens (the boolean policy surface).
CAPABILITIES: tuple[str, ...] = (
    "passive_recon",
    "active_recon",
    "safe_scanning",
    "authenticated_checks",
    "state_changing_checks",
    "public_poc_execution",
    "custom_poc_execution",
    "command_execution_proof",
    # web3 / EVM (fork & sim are sandboxed, non-live -> auto-able; live_transaction
    # is a HIGH_RISK capability handled in policy.py, never auto)
    "evm_static",
    "evm_fork_sim",
    "evm_fuzz",
    "evm_symbolic",
)


def _host_match(pattern: str, host: str) -> bool:
    pattern = pattern.lower()
    if pattern.startswith("*."):
        return host == pattern[2:] or host.endswith(pattern[1:])
    return host == pattern


def _path_match(glob: str, path: str) -> bool:
    if glob in ("**", "/**"):
        return True
    return fnmatch(path, glob)


class Restriction(BaseModel):
    """On a matching target+route, ONLY these capabilities remain enabled;
    everything else is forced off."""

    target: str
    path_glob: str = "**"
    allowed: list[str] = Field(default_factory=list)


class CapabilityPolicy(BaseModel):
    policy_version: int = 1
    defaults: dict[str, bool] = Field(default_factory=dict)
    targets: dict[str, dict[str, bool]] = Field(default_factory=dict)
    restrictions: list[Restriction] = Field(default_factory=list)

    def resolve(self, host: str, path: str = "/") -> dict[str, bool]:
        host = host.lower()
        effective: dict[str, bool] = {c: False for c in CAPABILITIES}
        effective.update(self.defaults)
        if host in self.targets:
            effective.update(self.targets[host])
        for r in self.restrictions:
            if _host_match(r.target, host) and _path_match(r.path_glob, path):
                allowed = set(r.allowed)
                effective = {c: (effective.get(c, False) and c in allowed) for c in effective}
        return effective
