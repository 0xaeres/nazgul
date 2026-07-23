// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Vulnerable: authorizes with tx.origin (phishable). Slither -> `tx-origin`.
contract AuthTxOrigin {
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    function setOwner(address newOwner) external {
        require(tx.origin == owner, "not owner");
        owner = newOwner;
    }
}
