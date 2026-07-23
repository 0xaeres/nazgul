// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Vulnerable: delegatecall to a caller-supplied address -> attacker runs
/// arbitrary code in this contract's storage context. Slither -> `controlled-delegatecall`.
contract ProxyDelegate {
    function forward(address target, bytes calldata data) external {
        (bool ok, ) = target.delegatecall(data);
        require(ok, "delegatecall failed");
    }
}
