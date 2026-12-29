// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/**
 * @title BnbPrivateAgentGuard
 * @notice Non-custodial on-chain spend policy and post-quantum + Nym Mixnet
 *         evidence commitment registry for autonomous AI agents on BNB Smart Chain.
 *         Raw NIST FIPS 204 ML-DSA-65 signatures (3,309 B) stay off-chain; this
 *         contract anchors compact 32-byte SHA3-256 / Keccak-256 commitments
 *         alongside per-agent spend caps, recipient allowlists, and replay-safe nonces.
 */
contract BnbPrivateAgentGuard {
    struct AgentPolicy {
        address owner;
        uint256 maxPerTxWei;
        uint256 dailyLimitWei;
        uint256 spentTodayWei;
        uint64 windowStart;
        uint64 nonce;
        bool active;
        bool requireMixnetEvidence;
        bool requirePqCommitment;
        bytes32 pqPublicKeyCommitment;
    }

    struct AnchoredReceipt {
        address agent;
        address recipient;
        uint256 amountWei;
        uint64 nonce;
        uint64 timestamp;
        bytes32 pqCommitment;
        bytes32 mixnetEvidenceHash;
        bytes32 resourceHash;
    }

    mapping(address => AgentPolicy) public policies;
    mapping(address => mapping(address => bool)) public allowedRecipients;
    mapping(address => bool) public restrictRecipients;
    mapping(bytes32 => AnchoredReceipt) public receipts;
    mapping(bytes32 => bool) public usedReceiptIds;

    uint256 public constant DAY_SECONDS = 86400;

    event PolicyConfigured(
        address indexed agent,
        address indexed owner,
        uint256 maxPerTxWei,
        uint256 dailyLimitWei,
        bool requireMixnetEvidence,
        bool requirePqCommitment,
        bytes32 pqPublicKeyCommitment
    );
    event RecipientAllowlistUpdated(address indexed agent, address indexed recipient, bool allowed);
    event RecipientRestrictionUpdated(address indexed agent, bool restricted);
    event PolicyPaused(address indexed agent, bool active);
    event AgentPaymentAnchored(
        bytes32 indexed receiptId,
        address indexed agent,
        address indexed recipient,
        uint256 amountWei,
        uint64 nonce,
        bytes32 pqCommitment,
        bytes32 mixnetEvidenceHash,
        bytes32 resourceHash
    );

    error Unauthorized();
    error InvalidAddress();
    error PolicyInactive();
    error InvalidLimit();
    error ExceedsPerTxCap(uint256 requested, uint256 maxPerTxWei);
    error ExceedsDailyLimit(uint256 projected, uint256 dailyLimitWei);
    error RecipientNotAllowed(address recipient);
    error MissingPqCommitment();
    error MissingMixnetEvidence();
    error NonceMismatch(uint64 expected, uint64 provided);
    error ReceiptAlreadyAnchored(bytes32 receiptId);
    error TransferFailed();

    modifier onlyPolicyOwner(address agent) {
        AgentPolicy storage p = policies[agent];
        if (p.owner != address(0) && p.owner != msg.sender) revert Unauthorized();
        _;
    }

    function configurePolicy(
        address agent,
        uint256 maxPerTxWei,
        uint256 dailyLimitWei,
        bool requireMixnetEvidence,
        bool requirePqCommitment,
        bytes32 pqPublicKeyCommitment
    ) external onlyPolicyOwner(agent) {
        if (agent == address(0)) revert InvalidAddress();
        if (maxPerTxWei == 0 || dailyLimitWei < maxPerTxWei) revert InvalidLimit();
        if (requirePqCommitment && pqPublicKeyCommitment == bytes32(0)) revert MissingPqCommitment();

        AgentPolicy storage p = policies[agent];
        if (p.owner == address(0)) {
            p.owner = msg.sender;
            p.windowStart = uint64(block.timestamp);
        }
        p.maxPerTxWei = maxPerTxWei;
        p.dailyLimitWei = dailyLimitWei;
        p.active = true;
        p.requireMixnetEvidence = requireMixnetEvidence;
        p.requirePqCommitment = requirePqCommitment;
        p.pqPublicKeyCommitment = pqPublicKeyCommitment;

        emit PolicyConfigured(
            agent,
            p.owner,
            maxPerTxWei,
            dailyLimitWei,
            requireMixnetEvidence,
            requirePqCommitment,
            pqPublicKeyCommitment
        );
    }

    function setRecipientRestriction(address agent, bool restricted) external onlyPolicyOwner(agent) {
        if (policies[agent].owner == address(0)) revert Unauthorized();
        restrictRecipients[agent] = restricted;
        emit RecipientRestrictionUpdated(agent, restricted);
    }

    function setAllowedRecipient(address agent, address recipient, bool allowed) external onlyPolicyOwner(agent) {
        if (policies[agent].owner == address(0)) revert Unauthorized();
        if (recipient == address(0)) revert InvalidAddress();
        allowedRecipients[agent][recipient] = allowed;
        emit RecipientAllowlistUpdated(agent, recipient, allowed);
    }

    function setPolicyActive(address agent, bool active) external onlyPolicyOwner(agent) {
        if (policies[agent].owner == address(0)) revert Unauthorized();
        policies[agent].active = active;
        emit PolicyPaused(agent, active);
    }

    /**
     * @notice Enforces spend policy, verifies replay-safe nonce, anchors PQ + Mixnet
     *         commitments, and forwards native BNB payment to recipient in one atomic tx.
     */
    function executeGuardedPayment(
        address payable recipient,
        uint64 expectedNonce,
        bytes32 pqCommitment,
        bytes32 mixnetEvidenceHash,
        bytes32 resourceHash
    ) external payable returns (bytes32 receiptId) {
        if (recipient == address(0)) revert InvalidAddress();
        AgentPolicy storage p = policies[msg.sender];
        if (!p.active) revert PolicyInactive();
        if (p.nonce != expectedNonce) revert NonceMismatch(p.nonce, expectedNonce);
        if (p.requirePqCommitment && pqCommitment == bytes32(0)) revert MissingPqCommitment();
        if (p.requireMixnetEvidence && mixnetEvidenceHash == bytes32(0)) revert MissingMixnetEvidence();
        if (restrictRecipients[msg.sender] && !allowedRecipients[msg.sender][recipient]) {
            revert RecipientNotAllowed(recipient);
        }
        if (msg.value == 0 || msg.value > p.maxPerTxWei) {
            revert ExceedsPerTxCap(msg.value, p.maxPerTxWei);
        }

        if (block.timestamp >= uint256(p.windowStart) + DAY_SECONDS) {
            p.windowStart = uint64(block.timestamp);
            p.spentTodayWei = 0;
        }
        uint256 projected = p.spentTodayWei + msg.value;
        if (projected > p.dailyLimitWei) {
            revert ExceedsDailyLimit(projected, p.dailyLimitWei);
        }

        receiptId = keccak256(
            abi.encodePacked(
                block.chainid,
                address(this),
                msg.sender,
                recipient,
                msg.value,
                expectedNonce,
                pqCommitment,
                mixnetEvidenceHash,
                resourceHash
            )
        );
        if (usedReceiptIds[receiptId]) revert ReceiptAlreadyAnchored(receiptId);

        // Checks-Effects-Interactions
        usedReceiptIds[receiptId] = true;
        p.nonce = expectedNonce + 1;
        p.spentTodayWei = projected;

        receipts[receiptId] = AnchoredReceipt({
            agent: msg.sender,
            recipient: recipient,
            amountWei: msg.value,
            nonce: expectedNonce,
            timestamp: uint64(block.timestamp),
            pqCommitment: pqCommitment,
            mixnetEvidenceHash: mixnetEvidenceHash,
            resourceHash: resourceHash
        });

        (bool ok, ) = recipient.call{value: msg.value}("");
        if (!ok) revert TransferFailed();

        emit AgentPaymentAnchored(
            receiptId,
            msg.sender,
            recipient,
            msg.value,
            expectedNonce,
            pqCommitment,
            mixnetEvidenceHash,
            resourceHash
        );
    }

    function remainingDailyAllowance(address agent) external view returns (uint256) {
        AgentPolicy storage p = policies[agent];
        if (!p.active) return 0;
        if (block.timestamp >= uint256(p.windowStart) + DAY_SECONDS) {
            return p.dailyLimitWei;
        }
        return p.dailyLimitWei > p.spentTodayWei ? p.dailyLimitWei - p.spentTodayWei : 0;
    }
}
