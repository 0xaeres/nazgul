"""Pure normalizers: raw tool output -> typed EVM findings / deltas.

These are the deterministic, testable half of every EVM adapter. They never
shell out; a real binary's stdout is fed straight in, so tests exercise the
exact code that production uses.
"""

from __future__ import annotations

import json
from typing import Any

from .schemas import BalanceDelta, EvmFinding

_SEVERITY = {
    "High": "high", "Medium": "medium", "Low": "low",
    "Informational": "info", "Optimization": "info",
}


def parse_slither(raw: str | dict[str, Any]) -> list[EvmFinding]:
    """Parse Slither JSON (`slither --json -`) into typed findings."""
    data = json.loads(raw) if isinstance(raw, str) else raw
    results = data.get("results") or {}
    detectors = results.get("detectors", data.get("detectors", []))

    findings: list[EvmFinding] = []
    for i, det in enumerate(detectors):
        contract = function = None
        lines: list[int] = []
        for el in det.get("elements", []):
            sm = el.get("source_mapping") or {}
            lines += sm.get("lines", [])
            if el.get("type") == "function":
                function = el.get("name")
            elif el.get("type") == "contract":
                contract = el.get("name")
        findings.append(EvmFinding(
            finding_id=f"SL-{i + 1}",
            detector=det.get("check", ""),
            severity=_SEVERITY.get(det.get("impact", ""), "info"),
            confidence=str(det.get("confidence", "")).lower(),
            contract=contract,
            function=function,
            lines=sorted(set(lines)),
            description=str(det.get("description", ""))[:500],
        ))
    return findings


def measure_balance_deltas(pre: dict[str, int], post: dict[str, int]) -> list[BalanceDelta]:
    """Measured impact (INV-24): post - pre per address across a fork run."""
    addresses = sorted(set(pre) | set(post))
    return [
        BalanceDelta(
            address=a, pre=int(pre.get(a, 0)), post=int(post.get(a, 0)),
            delta=int(post.get(a, 0)) - int(pre.get(a, 0)),
        )
        for a in addresses
    ]
