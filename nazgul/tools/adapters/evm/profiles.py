"""Typed EVM profiles (plan PART E5). An agent selects a profile id; it never
supplies raw flags, an RPC method, a private key, or a `cast send` string. Each
profile fixes its capability + execution mode; live_transaction is the only one
requiring approval, and it maps to the HIGH_RISK `live_transaction` capability
(EXPLICIT in policy.py) so it can never auto-execute."""

from __future__ import annotations

from dataclasses import dataclass

from .schemas import ExecutionMode


@dataclass(frozen=True)
class EvmProfile:
    profile_id: str
    capability_required: str
    execution_mode: ExecutionMode
    requires_approval: bool


PROFILES: dict[str, EvmProfile] = {
    "evm_static_analysis": EvmProfile("evm_static_analysis", "evm_static", ExecutionMode.STATIC_ONLY, False),
    "evm_symbolic_execution": EvmProfile("evm_symbolic_execution", "evm_symbolic", ExecutionMode.STATIC_ONLY, False),
    "evm_invariant_fuzz": EvmProfile("evm_invariant_fuzz", "evm_fuzz", ExecutionMode.LOCAL_FRESH, False),
    "evm_fork_simulation": EvmProfile("evm_fork_simulation", "evm_fork_sim", ExecutionMode.LATEST_FORK, False),
    "evm_live_transaction": EvmProfile("evm_live_transaction", "live_transaction", ExecutionMode.LIVE_TX, True),
}
