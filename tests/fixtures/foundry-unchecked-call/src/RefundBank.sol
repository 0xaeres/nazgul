// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Vulnerable: refund() clears the credit and then does an UNCHECKED `send`.
/// If the recipient can't accept ETH, the send silently fails but the credit is
/// already zeroed -> the funds are stuck in the bank and the user's claim is gone.
/// Slither -> `unchecked-send`.
contract RefundBank {
    mapping(address => uint256) public credit;

    function deposit() external payable {
        credit[msg.sender] += msg.value;
    }

    function refund(address payable to) external {
        uint256 amount = credit[to];
        credit[to] = 0;      // effect applied unconditionally
        to.send(amount);     // return value ignored (unchecked)
    }
}
