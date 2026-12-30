// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "BnbPrivateAgentVault.sol";

/// An agent that tries to spend the same pass again whenever the recipient calls it back.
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

    function again() external {
        try vault.pay(saved, savedPass) {} catch (bytes memory e) {
            reentryError = e;
        }
    }
}

/// The agent's accomplice: an approved recipient that calls back while being paid.
contract CallbackRecipient {
    ReentrantAgent private immutable accomplice;

    constructor(ReentrantAgent accomplice_) {
        accomplice = accomplice_;
    }

    receive() external payable {
        accomplice.again();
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
