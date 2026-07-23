// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Patched control: provides an owner-gated withdraw path (resolves the locked
/// ether without introducing an unprotected drain). Slither is silent.
contract PiggyFixed {
    address private immutable owner;

    constructor() {
        owner = msg.sender;
    }

    function deposit() external payable {}

    function withdraw() external {
        require(msg.sender == owner, "not owner");
        payable(owner).transfer(address(this).balance);
    }
}
