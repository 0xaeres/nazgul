// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Deliberately vulnerable fixture: classic reentrancy.
/// The external call happens BEFORE the balance is zeroed, so a malicious
/// receiver can re-enter withdraw() and drain the contract.
/// Slither should flag `reentrancy-eth` (High).
contract VaultVulnerable {
    mapping(address => uint256) public balances;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw() external {
        uint256 amount = balances[msg.sender];
        require(amount > 0, "no balance");
        (bool ok, ) = msg.sender.call{value: amount}(""); // interaction before effect
        require(ok, "transfer failed");
        balances[msg.sender] = 0; // effect after interaction -> reentrant
    }
}
