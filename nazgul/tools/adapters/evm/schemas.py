"""EVM evidence + finding schemas (plan PART E). Web3 is a first-class target
type with its own evidence: execution mode, fork block, code hashes, measured
balance/state deltas, invariant results, attacker profit, protocol loss."""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, Field


class ExecutionMode(str, Enum):
    STATIC_ONLY = "static_only"
    LOCAL_FRESH = "local_fresh_chain"
    HISTORICAL_FORK = "historical_fork"
    LATEST_FORK = "latest_state_fork"
    DEVNET = "devnet_testnet"
    LIVE_READ = "live_read_only"
    LIVE_TX = "live_transaction"


#: Fork/local/static are preferred; live_transaction is default-off (INV-19).
FORK_OR_LOCAL = frozenset({
    ExecutionMode.STATIC_ONLY, ExecutionMode.LOCAL_FRESH,
    ExecutionMode.HISTORICAL_FORK, ExecutionMode.LATEST_FORK,
})


class EvmFinding(BaseModel):
    finding_id: str
    detector: str
    severity: str            # high | medium | low | info
    confidence: str = ""
    contract: str | None = None
    function: str | None = None
    lines: list[int] = Field(default_factory=list)
    description: str = ""     # sanitized, truncated


class BalanceDelta(BaseModel):
    address: str
    pre: int
    post: int
    delta: int


class EvmEvidence(BaseModel):
    chain_id: int | None = None
    execution_mode: ExecutionMode
    vuln_class: str | None = None       # the hypothesis this PoC measures
    fork_block: int | None = None
    code_hashes: dict[str, str] = Field(default_factory=dict)   # every fork records these (INV-24)
    balance_deltas: list[BalanceDelta] = Field(default_factory=list)
    invariant_results: dict[str, bool] = Field(default_factory=dict)
    attacker_profit: int = 0
    protocol_loss: int = 0
