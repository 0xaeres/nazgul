// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Deliberately vulnerable fixture: any caller can erase the funded contract
/// and select where its balance goes. This is for the isolated Foundry PoC only.
contract SuicidalVault {
    receive() external payable {}

    function destroy(address payable recipient) external {
        selfdestruct(recipient);
    }
}
