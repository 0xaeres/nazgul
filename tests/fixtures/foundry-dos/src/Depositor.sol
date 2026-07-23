// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Piggy} from "./Piggy.sol";

contract Depositor {
    Piggy public piggy;

    constructor(Piggy p) {
        piggy = p;
    }

    function go() external {
        piggy.deposit{value: address(this).balance}();
    }

    receive() external payable {}
}
