"""Slither detector -> vulnerability class (grounded in `slither --list-detectors`).

Single source of truth shared by hypothesis derivation (pipeline) and evidence
matching (judge). Only detectors worth hypothesizing on are mapped; everything
unmapped falls back to its detector prefix. Severity filtering (medium+) is
applied by callers, so low/info detectors here are harmless.
"""

from __future__ import annotations

DETECTOR_CLASS: dict[str, str] = {
    # reentrancy
    "reentrancy-eth": "reentrancy",
    "reentrancy-no-eth": "reentrancy",
    "reentrancy-balance": "reentrancy",
    "reentrancy-benign": "reentrancy",
    "reentrancy-events": "reentrancy",
    "reentrancy-unlimited-gas": "reentrancy",
    # access control
    "suicidal": "access-control",
    "tx-origin": "access-control",
    "protected-vars": "access-control",
    "incorrect-modifier": "access-control",
    "events-access": "access-control",
    # arbitrary fund transfer
    "arbitrary-send-eth": "arbitrary-send",
    "arbitrary-send-erc20": "arbitrary-send",
    "arbitrary-send-erc20-permit": "arbitrary-send",
    # delegatecall
    "controlled-delegatecall": "delegatecall",
    "delegatecall-loop": "delegatecall",
    # upgradeability / proxy
    "unprotected-upgrade": "upgradeability",
    "multiple-constructors": "upgradeability",
    "shadowing-state": "upgradeability",
    "shadowing-abstract": "upgradeability",
    "reused-constructor": "upgradeability",
    "void-cst": "upgradeability",
    # unchecked calls / returns
    "unchecked-transfer": "unchecked-call",
    "unchecked-lowlevel": "unchecked-call",
    "unchecked-send": "unchecked-call",
    "return-bomb": "unchecked-call",
    "unused-return": "unchecked-call",
    # bad randomness
    "weak-prng": "bad-randomness",
    "gelato-unprotected-randomness": "bad-randomness",
    # oracle
    "chainlink-feed-registry": "oracle",
    "chronicle-unchecked-price": "oracle",
    "pyth-unchecked-confidence": "oracle",
    "pyth-unchecked-publishtime": "oracle",
    "pyth-deprecated-functions": "oracle",
    # arithmetic / logic
    "divide-before-multiply": "arithmetic",
    "incorrect-exp": "arithmetic",
    "incorrect-shift": "arithmetic",
    "incorrect-equality": "arithmetic",
    "tautology": "arithmetic",
    "tautological-compare": "arithmetic",
    "boolean-cst": "arithmetic",
    # uninitialized
    "uninitialized-state": "uninitialized",
    "uninitialized-storage": "uninitialized",
    "uninitialized-local": "uninitialized",
    "uninitialized-fptr-cst": "uninitialized",
    # storage / memory corruption
    "array-by-reference": "storage-corruption",
    "controlled-array-length": "storage-corruption",
    "storage-array": "storage-corruption",
    "mapping-deletion": "storage-corruption",
    "abiencoderv2-array": "storage-corruption",
    # denial of service
    "msg-value-loop": "dos",
    "calls-loop": "dos",
    "locked-ether": "dos",
    # signature / encoding
    "encode-packed-collision": "signature",
    "domain-separator-collision": "signature",
    # token-standard conformance
    "erc20-interface": "token-standard",
    "erc721-interface": "token-standard",
    # time dependence
    "timestamp": "weak-time",
}

SEV_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}


def detector_class(detector: str) -> str:
    if detector in DETECTOR_CLASS:
        return DETECTOR_CLASS[detector]
    return detector.split("-")[0] if detector else "unknown"
