// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {RewardPool} from "./RewardPool.sol";

contract Staker {
    RewardPool public pool;

    constructor(RewardPool p) {
        pool = p;
    }

    function go() external {
        pool.stake{value: address(this).balance}();
    }

    function claim(uint256 reward) external {
        pool.withdrawReward(reward);
    }

    receive() external payable {}
}
