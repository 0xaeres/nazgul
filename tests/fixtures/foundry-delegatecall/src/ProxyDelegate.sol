// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Deliberately vulnerable fixture: caller-controlled delegatecall can overwrite
/// slot zero, which stores `owner`.
contract ProxyDelegate {
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    receive() external payable {}

    function forward(address target, bytes calldata data) external {
        (bool ok, ) = target.delegatecall(data);
        require(ok, "delegatecall failed");
    }

    function withdraw() external {
        require(msg.sender == owner, "not owner");
        payable(owner).transfer(address(this).balance);
    }
}

/// Its slot-zero layout intentionally collides with ProxyDelegate.owner.
contract MaliciousDelegate {
    address public owner;

    function claimOwner() external {
        owner = msg.sender;
    }
}
