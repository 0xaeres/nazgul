// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Vulnerable: accepts ETH but exposes no withdrawal path, so deposited funds
/// are locked forever. Slither -> `locked-ether`.
contract Piggy {
    function deposit() external payable {}
}
