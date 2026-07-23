"""Live end-to-end through the CLI (real slither + forge). Runs here; auto-skips
only where the toolchain is absent."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from nazgul.cli import main

pytestmark = pytest.mark.skipif(
    shutil.which("slither") is None or shutil.which("forge") is None,
    reason="slither/forge not installed",
)

EVM = Path(__file__).parent / "fixtures" / "evm"
FOUNDRY = Path(__file__).parent / "fixtures" / "foundry"
ACCESS_CONTROL_FOUNDRY = Path(__file__).parent / "fixtures" / "foundry-access-control"


def test_cli_assess_vulnerable_confirms(capsys):
    code = main(["assess", str(EVM / "VaultVulnerable.sol"),
                 "--poc", str(FOUNDRY), "--class", "reentrancy"])
    out = capsys.readouterr().out
    assert code == 2, out                      # confirmed -> exit 2
    assert "confirmed" in out.lower()
    assert "Reentrancy" in out


def test_cli_assess_patched_not_confirmed(capsys):
    code = main(["assess", str(EVM / "VaultFixed.sol")])   # no PoC
    capsys.readouterr()
    assert code == 0                            # nothing confirmed


def test_cli_assess_local_poc_confirms_access_control(capsys):
    code = main([
        "assess", str(ACCESS_CONTROL_FOUNDRY / "src" / "SuicidalVault.sol"),
        "--poc", str(ACCESS_CONTROL_FOUNDRY), "--local-poc",
    ])
    out = capsys.readouterr().out
    assert code == 2, out
    assert "confirmed" in out.lower()
    assert "Access Control" in out
