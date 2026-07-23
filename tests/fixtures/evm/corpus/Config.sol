// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Vulnerable: `admin` is never initialized, so it is the zero address and the
/// access check is meaningless (or wrong). Slither -> `uninitialized-state`.
contract Config {
    address public admin;

    function isAdmin(address who) external view returns (bool) {
        return who == admin;
    }
}
