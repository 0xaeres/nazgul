// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Vulnerable: reward math divides before multiplying, so when reward < total
/// the division truncates to zero and the staker is paid nothing they are owed.
/// Slither -> `divide-before-multiply`.
contract RewardPool {
    mapping(address => uint256) public shares;
    uint256 public total;

    receive() external payable {}

    function stake() external payable {
        shares[msg.sender] += msg.value;
        total += msg.value;
    }

    function withdrawReward(uint256 reward) external {
        uint256 amount = reward / total * shares[msg.sender]; // precision loss
        payable(msg.sender).transfer(amount);
    }
}
