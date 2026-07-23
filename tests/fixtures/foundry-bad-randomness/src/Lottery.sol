// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Vulnerable: the winning number is derived from block properties, which are
/// visible to the caller within the same transaction. Slither -> `weak-prng`.
contract Lottery {
    receive() external payable {}

    function play(uint256 guess) external payable {
        require(msg.value == 1 ether, "stake is 1 ether");
        uint256 win = uint256(keccak256(abi.encodePacked(block.timestamp, block.prevrandao))) % 100;
        if (guess == win) {
            payable(msg.sender).transfer(address(this).balance);
        }
    }
}
