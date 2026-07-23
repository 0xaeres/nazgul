// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Patched control: randomness comes from an injected seed (stand-in for a VRF),
/// not block properties. Slither is silent on weak-prng.
contract LotteryFixed {
    uint256 private seed;

    constructor(uint256 s) {
        seed = s;
    }

    function winner() external view returns (uint256) {
        return uint256(keccak256(abi.encodePacked(seed))) % 100;
    }
}
