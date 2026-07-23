// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {RefundBank} from "./RefundBank.sol";

/// A depositor that cannot receive ETH (its receive reverts). When the bank
/// tries to refund it via `send`, the transfer fails silently.
contract Rejector {
    RefundBank public bank;

    constructor(RefundBank b) {
        bank = b;
    }

    function doDeposit() external {
        bank.deposit{value: address(this).balance}();
    }

    receive() external payable {
        revert("cannot receive");
    }
}
