// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/**
 * @title BnbPrivateAgentGuard
 * @notice Non-custodial on-chain spend policy and post-quantum + Nym Mixnet
 *         evidence commitment registry for autonomous AI agents on BNB Smart Chain.
 *         - True rolling 24-hour spend window (tracks timestamped spend records
 *           within the sliding 86,400-second window so agents cannot double-spend
 *           across fixed UTC boundary resets).
 *         - Anti-front-running self-registration: only the agent itself (msg.sender)
 *           can claim and configure its initial policy and appoint a guardian owner.
 *         - Compact 32-byte SHA3-256 / Keccak-256 commitments anchor off-chain
 *           NIST FIPS 204 ML-DSA-65 signatures (3,309 B) and Nym routing evidence.
 */
contract BnbPrivateAgentGuard {
    struct AgentPolicy {
        address owner;
        uint256 maxPerTxWei;
        uint256 dailyLimitWei;
        uint64 nonce;
        bool active;
        bool requireMixnetEvidence;
        bool requirePqCommitment;
        bytes32 pqPublicKeyCommitment;
    }

    struct SpendEntry {
        uint64 timestamp;
        uint192 amountWei;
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

    // Sliding 24-hour spend ledger per agent (circular-pruned by head index)
    mapping(address => SpendEntry[]) private spendHistory;
    mapping(address => uint256) private spendHistoryHead;
    mapping(address => uint256) private rollingSpentWei;

    uint256 public constant DAY_SECONDS = 86400;
    uint256 public constant MAX_PRUNE_PER_CALL = 64;

    event PolicyConfigured(
        address indexed agent,
        address indexed owner,
        uint256 maxPerTxWei,
        uint256 dailyLimitWei,
        bool requireMixnetEvidence,
        bool requirePqCommitment,
        bytes32 pqPublicKeyCommitment
    );
    event OwnerTransferred(address indexed agent, address indexed previousOwner, address indexed newOwner);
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
    error PolicyAlreadyConfigured();
    error PolicyInactive();
    error InvalidLimit();
    error AmountOverflow();
    error ExceedsPerTxCap(uint256 requested, uint256 maxPerTxWei);
    error ExceedsRollingDailyLimit(uint256 projected, uint256 dailyLimitWei);
    error RecipientNotAllowed(address recipient);
    error MissingPqCommitment();
    error MissingMixnetEvidence();
    error NonceMismatch(uint64 expected, uint64 provided);
    error ReceiptAlreadyAnchored(bytes32 receiptId);
    error TransferFailed();

    modifier onlyPolicyOwner(address agent) {
        AgentPolicy storage p = policies[agent];
        if (p.owner == address(0) || p.owner != msg.sender) revert Unauthorized();
        _;
    }

    /**
     * @notice Initial policy registration MUST be called by the agent address itself
     *         (msg.sender) to prevent third-party front-running of unconfigured agents.
     *         The agent may designate itself or a separate guardian multisig as `owner`.
     */
    function registerPolicy(
        address owner,
        uint256 maxPerTxWei,
        uint256 dailyLimitWei,
        bool requireMixnetEvidence,
        bool requirePqCommitment,
        bytes32 pqPublicKeyCommitment
    ) external {
        address agent = msg.sender;
        if (owner == address(0)) revert InvalidAddress();
        if (policies[agent].owner != address(0)) revert PolicyAlreadyConfigured();
        if (maxPerTxWei == 0 || dailyLimitWei < maxPerTxWei) revert InvalidLimit();
        if (requirePqCommitment && pqPublicKeyCommitment == bytes32(0)) revert MissingPqCommitment();

        policies[agent] = AgentPolicy({
            owner: owner,
            maxPerTxWei: maxPerTxWei,
            dailyLimitWei: dailyLimitWei,
            nonce: 0,
            active: true,
            requireMixnetEvidence: requireMixnetEvidence,
            requirePqCommitment: requirePqCommitment,
            pqPublicKeyCommitment: pqPublicKeyCommitment
        });

        emit PolicyConfigured(
            agent,
            owner,
            maxPerTxWei,
            dailyLimitWei,
            requireMixnetEvidence,
            requirePqCommitment,
            pqPublicKeyCommitment
        );
    }

    /**
     * @notice Updates an already-registered agent policy. Callable only by the policy owner.
     */
    function updatePolicy(
        address agent,
        uint256 maxPerTxWei,
        uint256 dailyLimitWei,
        bool requireMixnetEvidence,
        bool requirePqCommitment,
        bytes32 pqPublicKeyCommitment
    ) external onlyPolicyOwner(agent) {
        if (maxPerTxWei == 0 || dailyLimitWei < maxPerTxWei) revert InvalidLimit();
        if (requirePqCommitment && pqPublicKeyCommitment == bytes32(0)) revert MissingPqCommitment();

        AgentPolicy storage p = policies[agent];
        p.maxPerTxWei = maxPerTxWei;
        p.dailyLimitWei = dailyLimitWei;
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

    function transferPolicyOwner(address agent, address newOwner) external onlyPolicyOwner(agent) {
        if (newOwner == address(0)) revert InvalidAddress();
        address prev = policies[agent].owner;
        policies[agent].owner = newOwner;
        emit OwnerTransferred(agent, prev, newOwner);
    }

    function setRecipientRestriction(address agent, bool restricted) external onlyPolicyOwner(agent) {
        restrictRecipients[agent] = restricted;
        emit RecipientRestrictionUpdated(agent, restricted);
    }

    function setAllowedRecipient(address agent, address recipient, bool allowed) external onlyPolicyOwner(agent) {
        if (recipient == address(0)) revert InvalidAddress();
        allowedRecipients[agent][recipient] = allowed;
        emit RecipientAllowlistUpdated(agent, recipient, allowed);
    }

    function setPolicyActive(address agent, bool active) external onlyPolicyOwner(agent) {
        policies[agent].active = active;
        emit PolicyPaused(agent, active);
    }

    function _pruneExpiredSpends(address agent) internal {
        SpendEntry[] storage entries = spendHistory[agent];
        uint256 head = spendHistoryHead[agent];
        uint256 len = entries.length;
        uint256 expiredSum = 0;
        uint256 steps = 0;

        while (head < len && steps < MAX_PRUNE_PER_CALL) {
            if (uint256(entries[head].timestamp) + DAY_SECONDS <= block.timestamp) {
                expiredSum += uint256(entries[head].amountWei);
                delete entries[head];
                unchecked {
                    ++head;
                    ++steps;
                }
            } else {
                break;
            }
        }

        if (expiredSum > 0) {
            spendHistoryHead[agent] = head;
            uint256 cur = rollingSpentWei[agent];
            rollingSpentWei[agent] = cur > expiredSum ? cur - expiredSum : 0;
        }
    }

    /**
     * @notice Enforces per-tx cap, true rolling 24h spend limit, recipient allowlist,
     *         replay-safe monotonic nonce, and PQ + Nym Mixnet commitment anchoring.
     */
    function executeGuardedPayment(
        address payable recipient,
        uint64 expectedNonce,
        bytes32 pqCommitment,
        bytes32 mixnetEvidenceHash,
        bytes32 resourceHash
    ) external payable returns (bytes32 receiptId) {
        if (recipient == address(0)) revert InvalidAddress();
        if (msg.value > type(uint192).max) revert AmountOverflow();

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

        _pruneExpiredSpends(msg.sender);
        uint256 projected = rollingSpentWei[msg.sender] + msg.value;
        if (projected > p.dailyLimitWei) {
            revert ExceedsRollingDailyLimit(projected, p.dailyLimitWei);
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
        rollingSpentWei[msg.sender] = projected;
        spendHistory[msg.sender].push(
            SpendEntry({timestamp: uint64(block.timestamp), amountWei: uint192(msg.value)})
        );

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

    /**
     * @notice Computes true rolling 24-hour spend at the current block timestamp.
     */
    function rollingSpentLast24h(address agent) public view returns (uint256) {
        SpendEntry[] storage entries = spendHistory[agent];
        uint256 head = spendHistoryHead[agent];
        uint256 len = entries.length;
        uint256 activeSum = 0;

        for (uint256 i = head; i < len; ) {
            if (uint256(entries[i].timestamp) + DAY_SECONDS > block.timestamp) {
                activeSum += uint256(entries[i].amountWei);
            }
            unchecked {
                ++i;
            }
        }
        return activeSum;
    }

    function remainingDailyAllowance(address agent) external view returns (uint256) {
        AgentPolicy storage p = policies[agent];
        if (!p.active) return 0;
        uint256 spent = rollingSpentLast24h(agent);
        return p.dailyLimitWei > spent ? p.dailyLimitWei - spent : 0;
    }
}
