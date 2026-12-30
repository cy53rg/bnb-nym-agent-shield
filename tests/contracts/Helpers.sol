// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "BnbPrivateAgentVault.sol";

/// Agent and recipient in one: tries to spend the same pass twice from inside the transfer.
contract ReentrantAgent {
    BnbPrivateAgentVault public vault;
    BnbPrivateAgentVault.Payment private saved;
    bytes private savedPass;
    bytes public reentryError;

    function run(BnbPrivateAgentVault vault_, BnbPrivateAgentVault.Payment calldata p, bytes calldata pass) external {
        vault = vault_;
        saved = p;
        savedPass = pass;
        vault_.pay(p, pass);
    }

    receive() external payable {
        try vault.pay(saved, savedPass) {} catch (bytes memory e) {
            reentryError = e;
        }
    }
}

/// Stands in for a future post-quantum or multi-party checker.
contract ContractChecker {
    bytes32 public approved;

    function approve(bytes32 hash) external {
        approved = hash;
    }

    function isValidSignature(bytes32 hash, bytes calldata) external view returns (bytes4) {
        return hash == approved ? this.isValidSignature.selector : bytes4(0);
    }
}
