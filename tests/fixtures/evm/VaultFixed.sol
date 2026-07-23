// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Patched control: checks-effects-interactions. Balance is zeroed BEFORE the
/// external call, so re-entry finds nothing to withdraw. Slither should NOT
/// flag `reentrancy-eth` here. This is the negative control that proves the
/// finder is silent on correct code, not just noisy on vulnerable code.
contract VaultFixed {
    mapping(address => uint256) public balances;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw() external {
        uint256 amount = balances[msg.sender];
        require(amount > 0, "no balance");
        balances[msg.sender] = 0; // effect before interaction
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "transfer failed");
    }
}
