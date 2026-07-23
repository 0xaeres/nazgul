// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Patched control: delegatecall destination is a compile-time constant (not
/// tainted by any input), so the destination is not attacker-controlled.
/// Slither should be silent on `controlled-delegatecall`.
contract ProxyDelegateFixed {
    address constant IMPLEMENTATION = 0x000000000000000000000000000000000000dEaD;

    function forward(bytes calldata data) external {
        (bool ok, ) = IMPLEMENTATION.delegatecall(data);
        require(ok, "delegatecall failed");
    }
}
