// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Vulnerable: accepts ether but has no withdraw path -> funds locked forever.
/// Slither -> `locked-ether`.
contract Piggy {
    function deposit() external payable {}
}
