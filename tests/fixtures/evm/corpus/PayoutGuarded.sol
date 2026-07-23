// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Patched control: fixed destination (owner) + access control. No arbitrary
/// send — Slither should be silent.
contract PayoutGuarded {
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    receive() external payable {}

    function pay(uint256 amount) external {
        require(msg.sender == owner, "not owner");
        payable(owner).transfer(amount);
    }
}
