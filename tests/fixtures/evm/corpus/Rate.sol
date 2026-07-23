// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Vulnerable: divides before multiplying -> precision loss. Slither ->
/// `divide-before-multiply`.
contract Rate {
    function calc(uint256 a, uint256 b, uint256 c) external pure returns (uint256) {
        return a / b * c;
    }
}
