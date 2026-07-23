"""Labeled EVM corpus: each class has a vulnerable case and a patched negative
control. Recall is measured on the vulnerable cases, false positives on the
patched ones — otherwise you only learn whether the tool fires where you expect
a bug, never whether it stays quiet where you don't."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

_FIX = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "evm"


@dataclass(frozen=True)
class Case:
    path: str
    expected_class: str
    label: str          # "vulnerable" | "patched"


_C = _FIX / "corpus"

CORPUS: list[Case] = [
    Case(str(_FIX / "VaultVulnerable.sol"), "reentrancy", "vulnerable"),
    Case(str(_FIX / "VaultFixed.sol"), "reentrancy", "patched"),
    Case(str(_C / "AuthTxOrigin.sol"), "access-control", "vulnerable"),
    Case(str(_C / "AuthMsgSender.sol"), "access-control", "patched"),
    Case(str(_C / "Payout.sol"), "arbitrary-send", "vulnerable"),
    Case(str(_C / "PayoutGuarded.sol"), "arbitrary-send", "patched"),
    Case(str(_C / "ProxyDelegate.sol"), "delegatecall", "vulnerable"),
    Case(str(_C / "ProxyDelegateFixed.sol"), "delegatecall", "patched"),
    Case(str(_C / "Notifier.sol"), "unchecked-call", "vulnerable"),
    Case(str(_C / "NotifierFixed.sol"), "unchecked-call", "patched"),
    Case(str(_C / "Config.sol"), "uninitialized", "vulnerable"),
    Case(str(_C / "ConfigFixed.sol"), "uninitialized", "patched"),
    Case(str(_C / "Lottery.sol"), "bad-randomness", "vulnerable"),
    Case(str(_C / "LotteryFixed.sol"), "bad-randomness", "patched"),
    Case(str(_C / "Rate.sol"), "arithmetic", "vulnerable"),
    Case(str(_C / "RateFixed.sol"), "arithmetic", "patched"),
    Case(str(_C / "Piggy.sol"), "dos", "vulnerable"),
    Case(str(_C / "PiggyFixed.sol"), "dos", "patched"),
]
