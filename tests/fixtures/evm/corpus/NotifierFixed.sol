// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Patched control: the low-level call's return is checked and reverts on
/// failure. Slither is silent.
contract NotifierFixed {
    function ping(address to) external {
        (bool ok, ) = to.call("");
        require(ok, "call failed");
    }
}
