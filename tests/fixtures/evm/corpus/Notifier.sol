// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Vulnerable: low-level call whose return value is ignored -> silent failures.
/// Slither -> `unchecked-lowlevel`.
contract Notifier {
    function ping(address to) external {
        to.call("");
    }
}
