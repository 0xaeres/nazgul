// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Vulnerable: `treasury` is never initialized, so it is the zero address.
/// payout() sends funds to it -> ETH is burned to address(0) and permanently
/// lost. Slither -> `uninitialized-state`.
contract Payroll {
    address public treasury;

    receive() external payable {}

    function payout(uint256 amount) external {
        payable(treasury).transfer(amount);
    }
}
