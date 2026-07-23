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

# Mythril reports SWC ids; map them to the same vulnerability classes so a
# second tool's findings correlate with Slither's rather than living in a
# parallel namespace.
SWC_CLASS: dict[str, str] = {
    "101": "arithmetic",            # integer overflow/underflow
    "104": "unchecked-call",        # unchecked call return value
    "105": "access-control",        # unprotected ether withdrawal
    "106": "access-control",        # unprotected SELFDESTRUCT
    "107": "reentrancy",
    "112": "delegatecall",          # delegatecall to untrusted callee
    "115": "access-control",        # tx.origin authorization
    "116": "weak-time",             # block values as a proxy for time
    "120": "bad-randomness",        # weak sources of randomness
    "124": "storage-corruption",    # write to arbitrary storage
    "127": "storage-corruption",    # arbitrary jump / function type
}


def detector_class(detector: str) -> str:
    """Map a tool's detector id to a vulnerability class. Handles both Slither
    detector names (`reentrancy-eth`) and Mythril SWC ids (`swc-107`)."""
    if not detector:
        return "unknown"
    d = detector.lower()
    if d in DETECTOR_CLASS:
        return DETECTOR_CLASS[d]
    if d.startswith("swc-"):
        return SWC_CLASS.get(d[4:], "unknown")
    return d.split("-")[0]
