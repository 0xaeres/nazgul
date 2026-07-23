// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Patched control: authorizes with msg.sender. Slither should be silent on
/// access control here.
contract AuthMsgSender {
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    function setOwner(address newOwner) external {
        require(msg.sender == owner, "not owner");
        owner = newOwner;
    }
}
