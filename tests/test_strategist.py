"""VulnerabilityStrategist tests — mocked model, hermetic (no CLI spawned)."""

from __future__ import annotations

import json

from nazgul.agents.strategist import VulnerabilityStrategistAgent
from nazgul.models import ClaudeCliClient


def model_returning(obj) -> ClaudeCliClient:
    # emulate `claude -p --output-format json` wrapping the model text in .result
    return ClaudeCliClient(runner=lambda argv: json.dumps({"result": json.dumps(obj)}))


def test_hypotheses_parsed_and_ranked():
    m = model_returning({"hypotheses": [
        {"vuln_class": "access-control", "likelihood": "medium", "priority": 0.4, "rationale": "tx.origin auth"},
        {"vuln_class": "reentrancy", "likelihood": "high", "priority": 0.9, "rationale": "call before state"},
    ]})
    h = VulnerabilityStrategistAgent(m).hypotheses(
        target="evm://Vault", static_findings=[{"detector": "reentrancy-eth", "severity": "high"}]
    )
    assert [x.vuln_class for x in h] == ["reentrancy", "access-control"]   # priority desc
    assert h[0].hypothesis_id == "HYP-001" and h[0].asset == "evm://Vault"


def test_malformed_items_skipped():
    m = model_returning({"hypotheses": [{"no_class": 1}, {"vuln_class": "reentrancy", "priority": 0.5}]})
    h = VulnerabilityStrategistAgent(m).hypotheses(target="evm://V", static_findings=[])
    assert len(h) == 1 and h[0].vuln_class == "reentrancy"
