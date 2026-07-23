// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Deliberately vulnerable fixture: any caller can transfer the vault balance
/// to an arbitrary recipient.
contract Payout {
    receive() external payable {}

    function pay(address payable to, uint256 amount) external {
        to.transfer(amount);
    }
}
