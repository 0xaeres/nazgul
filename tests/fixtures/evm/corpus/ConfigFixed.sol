// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Patched control: `admin` is initialized in the constructor. Slither is
/// silent on uninitialized state.
contract ConfigFixed {
    address public admin;

    constructor() {
        admin = msg.sender;
    }

    function isAdmin(address who) external view returns (bool) {
        return who == admin;
    }
}
