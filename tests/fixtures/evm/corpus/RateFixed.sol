// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Patched control: multiplies before dividing. Slither is silent.
contract RateFixed {
    function calc(uint256 a, uint256 b, uint256 c) external pure returns (uint256) {
        return a * c / b;
    }
}
