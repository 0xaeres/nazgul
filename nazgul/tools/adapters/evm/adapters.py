"""EVM adapters implementing the executor's Adapter protocol.

Each adapter = a deterministic normalizer + a `raw_provider` seam. In this R1
spike the provider is injected (canned output) or the default one raises
`ToolchainMissing` — so the shape is proven end-to-end through the chokepoint
without any binary installed. Wiring the real subprocess later is a one-function
swap; nothing else changes.
"""

from __future__ import annotations

from typing import Any, Callable

from nazgul.schemas import ToolAction

from .normalize import measure_balance_deltas, parse_mythril, parse_slither
from .schemas import EvmEvidence, ExecutionMode

RawProvider = Callable[[ToolAction, dict[str, str]], Any]


class ToolchainMissing(RuntimeError):
    """The real binary is not wired yet (R1 real-tool step)."""


def _unwired(tool: str) -> RawProvider:
    def _provider(action: ToolAction, secrets: dict[str, str]) -> Any:
        raise ToolchainMissing(f"{tool} not wired yet (R1 real-tool step)")
    return _provider


class SlitherAdapter:
    """Static analysis. Real: `slither <target> --json -`. Here: canned JSON."""

    name = "slither"

    def __init__(self, raw_provider: RawProvider | None = None):
        self._raw = raw_provider or _unwired("slither")

    def run(self, action: ToolAction, secrets: dict[str, str]) -> dict[str, Any]:
        findings = parse_slither(self._raw(action, secrets))
        return {
            "tool": "slither",
            "profile": action.profile,
            "finding_count": len(findings),
            "findings": [f.model_dump() for f in findings],
        }


class MythrilAdapter:
    """Symbolic execution. Real: `myth analyze <target> -o json`. Here: canned
    JSON. Complements Slither's pattern-matching with concrete-path analysis."""

    name = "mythril"

    def __init__(self, raw_provider: RawProvider | None = None):
        self._raw = raw_provider or _unwired("myth")

    def run(self, action: ToolAction, secrets: dict[str, str]) -> dict[str, Any]:
        findings = parse_mythril(self._raw(action, secrets))
        return {
            "tool": "mythril",
            "profile": action.profile,
            "finding_count": len(findings),
            "findings": [f.model_dump() for f in findings],
        }


class EvmSimAdapter:
    """EVM simulation adapter (local fresh chain OR fork). Runs an attack PoC and
    returns MEASURED evidence: balance deltas, invariant results, attacker profit,
    protocol loss. This is what turns a static smell into proof of impact.

    Real: `forge script` (local) or an Anvil fork sequence. Canned: injected dict
    with {pre, post, execution_mode, attacker, victim, invariants, block?}."""

    name = "evm_sim"

    def __init__(self, raw_provider: RawProvider | None = None):
        self._raw = raw_provider or _unwired("forge")

    def run(self, action: ToolAction, secrets: dict[str, str]) -> dict[str, Any]:
        raw = self._raw(action, secrets)
        deltas = measure_balance_deltas(raw.get("pre", {}), raw.get("post", {}))
        by_addr = {d.address: d for d in deltas}
        attacker = raw.get("attacker")
        victim = raw.get("victim")
        mode = raw.get("execution_mode")
        evidence = EvmEvidence(
            chain_id=raw.get("chain_id"),
            execution_mode=ExecutionMode(mode) if mode else ExecutionMode.LATEST_FORK,
            vuln_class=raw.get("vuln_class"),
            fork_block=raw.get("block"),
            code_hashes=raw.get("code_hashes", {}),
            balance_deltas=deltas,
            invariant_results=raw.get("invariants", {}),
            # Prefer a value the PoC measured directly from chain state; else
            # derive it from the observed balance deltas.
            attacker_profit=int(raw["attacker_profit"]) if "attacker_profit" in raw
            else (by_addr[attacker].delta if attacker in by_addr else 0),
            protocol_loss=int(raw["protocol_loss"]) if "protocol_loss" in raw
            else (-by_addr[victim].delta if victim in by_addr else 0),
        )
        return {"tool": "evm_sim", "profile": action.profile, "evidence": evidence.model_dump()}
