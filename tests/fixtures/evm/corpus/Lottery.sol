// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Vulnerable: derives a "random" winner from block properties, which a
/// validator can influence. Slither -> `weak-prng`.
contract Lottery {
    function winner() external view returns (uint256) {
        return uint256(keccak256(abi.encodePacked(block.timestamp, block.prevrandao))) % 100;
    }
}
