// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Vulnerable: sends ETH to a caller-supplied address with no access control.
/// Slither -> `arbitrary-send-eth`.
contract Payout {
    receive() external payable {}

    function pay(address payable to, uint256 amount) external {
        to.transfer(amount);
    }
}
