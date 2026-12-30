// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

interface IERC1271 {
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4);
}

/**
 * @title BnbPrivateAgentVault
 * @notice Holds an owner's BNB and lets one AI agent spend it, under two rules the
 *         agent cannot change: spending limits, and a fresh route pass for each payment.
 *
 *         A route pass is signed by a checker the owner chose. The checker signs only when
 *         the agent's request reaches it from a listed Nym exit node. No pass, no payment.
 *
 *         What a pass proves: this approval request arrived through Nym. It does not prove
 *         that the agent's other traffic, or this transaction's broadcast, used Nym.
 *
 *         The vault pays approved recipients only, and never the agent itself. Otherwise one
 *         pass could move money to the agent's wallet, where no rule applies.
 *
 *         The agent wallet needs gas money only. It can never withdraw or change a rule.
 *         The checker can never move funds or raise a limit.
 */
contract BnbPrivateAgentVault {
    struct Payment {
        address payable recipient;
        uint256 amountWei;
        uint64 nonce;
        bytes32 resourceHash;
        bytes32 evidenceHash;
        bytes32 pqCommitment;
        uint64 expiresAt;
    }

    struct SpendEntry {
        uint64 timestamp;
        uint192 amountWei;
    }

    uint256 public constant WINDOW_SECONDS = 1 days;
    uint256 public constant MAX_PASS_SECONDS = 30 minutes;
    uint256 public constant MAX_PRUNE_PER_CALL = 64;

    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant PASS_TYPEHASH = keccak256(
        "RoutePass(address agent,address recipient,uint256 amountWei,uint64 nonce,bytes32 resourceHash,bytes32 evidenceHash,bytes32 pqCommitment,uint64 expiresAt)"
    );
    uint256 private constant SECP256K1_HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    address public immutable owner;
    address public agent;
    address public checker;
    bool public paused;
    bool public restrictRecipients;
    uint64 public nonce;
    uint256 public maxPerTxWei;
    uint256 public dailyLimitWei;
    /// SHA3-256 of the agent's Ed25519 and ML-DSA-65 public keys, which sign its routing evidence.
    bytes32 public agentPqKeyCommitment;
    mapping(address => bool) public allowedRecipients;

    SpendEntry[] private spends;
    uint256 private spendHead;
    uint256 private spentInWindow;

    event Deposited(address indexed from, uint256 amountWei);
    event Withdrawn(address indexed to, uint256 amountWei);
    event AgentChanged(address indexed agent, bytes32 agentPqKeyCommitment);
    event CheckerChanged(address indexed checker);
    event LimitsChanged(uint256 maxPerTxWei, uint256 dailyLimitWei);
    event PausedChanged(bool paused);
    event RecipientRestrictionChanged(bool restricted);
    event RecipientChanged(address indexed recipient, bool allowed);
    event PrivatePayment(
        bytes32 indexed passHash,
        address indexed agent,
        address indexed recipient,
        uint256 amountWei,
        uint64 nonce,
        bytes32 resourceHash,
        bytes32 evidenceHash,
        bytes32 pqCommitment
    );

    error Unauthorized();
    error InvalidAddress();
    error AgentCannotControlRules();
    error InvalidLimit();
    error VaultPaused();
    error MissingEvidence();
    error NonceMismatch(uint64 expected, uint64 provided);
    error ExceedsPerTxCap(uint256 requested, uint256 maxPerTxWei);
    error ExceedsRollingDailyLimit(uint256 projected, uint256 dailyLimitWei);
    error RecipientNotAllowed(address recipient);
    error InsufficientVaultBalance(uint256 requested, uint256 available);
    error PassExpired(uint64 expiresAt);
    error PassTooLong(uint64 expiresAt);
    error InvalidRoutePass();
    error TransferFailed();

    modifier onlyOwner() {
        if (msg.sender != owner) revert Unauthorized();
        _;
    }

    constructor(
        address agent_,
        address checker_,
        uint256 maxPerTxWei_,
        uint256 dailyLimitWei_,
        bytes32 agentPqKeyCommitment_,
        address firstRecipient
    ) payable {
        owner = msg.sender;
        _setAgent(agent_, agentPqKeyCommitment_);
        _setChecker(checker_);
        _setLimits(maxPerTxWei_, dailyLimitWei_);
        restrictRecipients = true;
        emit RecipientRestrictionChanged(true);
        _setRecipient(firstRecipient, true);
        if (msg.value > 0) emit Deposited(msg.sender, msg.value);
    }

    receive() external payable {
        emit Deposited(msg.sender, msg.value);
    }

    // ---------------------------------------------------------------- owner

    function withdraw(address payable to, uint256 amountWei) external onlyOwner {
        if (to == address(0)) revert InvalidAddress();
        if (amountWei > address(this).balance) revert InsufficientVaultBalance(amountWei, address(this).balance);
        emit Withdrawn(to, amountWei);
        (bool ok, ) = to.call{value: amountWei}("");
        if (!ok) revert TransferFailed();
    }

    function setAgent(address agent_, bytes32 agentPqKeyCommitment_) external onlyOwner {
        _setAgent(agent_, agentPqKeyCommitment_);
    }

    /// @notice The checker may be a plain key or an ERC-1271 contract, so the owner can move
    ///         to a post-quantum or multi-party checker without moving funds.
    function setChecker(address checker_) external onlyOwner {
        _setChecker(checker_);
    }

    function setLimits(uint256 maxPerTxWei_, uint256 dailyLimitWei_) external onlyOwner {
        _setLimits(maxPerTxWei_, dailyLimitWei_);
    }

    function setPaused(bool paused_) external onlyOwner {
        paused = paused_;
        emit PausedChanged(paused_);
    }

    /// @notice Turning this off lets the agent pay any address, including a second wallet of its
    ///         own. Leave it on unless the agent is trusted with the full daily limit.
    function setRecipientRestriction(bool restricted) external onlyOwner {
        restrictRecipients = restricted;
        emit RecipientRestrictionChanged(restricted);
    }

    function setAllowedRecipient(address recipient, bool allowed) external onlyOwner {
        _setRecipient(recipient, allowed);
    }

    // ---------------------------------------------------------------- agent

    /// @notice Pays from the vault. Needs a pass for exactly these details that has not expired.
    function pay(Payment calldata p, bytes calldata pass) external returns (bytes32 passHash) {
        if (msg.sender != agent) revert Unauthorized();
        if (paused) revert VaultPaused();
        if (p.recipient == address(0) || p.recipient == address(this) || p.recipient == agent) {
            revert InvalidAddress();
        }
        if (p.nonce != nonce) revert NonceMismatch(nonce, p.nonce);
        if (p.evidenceHash == bytes32(0) || p.pqCommitment == bytes32(0)) revert MissingEvidence();
        if (restrictRecipients && !allowedRecipients[p.recipient]) revert RecipientNotAllowed(p.recipient);
        if (p.amountWei == 0 || p.amountWei > maxPerTxWei) revert ExceedsPerTxCap(p.amountWei, maxPerTxWei);

        _pruneExpiredSpends();
        uint256 projected = spentInWindow + p.amountWei;
        if (projected > dailyLimitWei) revert ExceedsRollingDailyLimit(projected, dailyLimitWei);
        if (p.amountWei > address(this).balance) revert InsufficientVaultBalance(p.amountWei, address(this).balance);

        if (p.expiresAt < block.timestamp) revert PassExpired(p.expiresAt);
        if (p.expiresAt > block.timestamp + MAX_PASS_SECONDS) revert PassTooLong(p.expiresAt);
        passHash = routePassHash(p);
        if (!_isCheckerSignature(passHash, pass)) revert InvalidRoutePass();

        // Effects before the transfer, so a recipient that calls back finds the pass used.
        nonce = p.nonce + 1;
        spentInWindow = projected;
        // Safe cast: amountWei <= maxPerTxWei, which _setLimits keeps within uint192.
        spends.push(SpendEntry({timestamp: uint64(block.timestamp), amountWei: uint192(p.amountWei)}));
        emit PrivatePayment(
            passHash, msg.sender, p.recipient, p.amountWei, p.nonce, p.resourceHash, p.evidenceHash, p.pqCommitment
        );

        (bool ok, ) = p.recipient.call{value: p.amountWei}("");
        if (!ok) revert TransferFailed();
    }

    // ---------------------------------------------------------------- views

    function domainSeparator() public view returns (bytes32) {
        return keccak256(
            abi.encode(
                DOMAIN_TYPEHASH, keccak256("BnbPrivateAgentVault"), keccak256("1"), block.chainid, address(this)
            )
        );
    }

    /// @notice The EIP-712 hash the checker signs for the current agent.
    function routePassHash(Payment calldata p) public view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                PASS_TYPEHASH,
                agent,
                p.recipient,
                p.amountWei,
                p.nonce,
                p.resourceHash,
                p.evidenceHash,
                p.pqCommitment,
                p.expiresAt
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
    }

    function spentLast24h() public view returns (uint256 total) {
        for (uint256 i = spendHead; i < spends.length; ++i) {
            if (uint256(spends[i].timestamp) + WINDOW_SECONDS > block.timestamp) total += spends[i].amountWei;
        }
    }

    function remainingDailyAllowance() external view returns (uint256) {
        uint256 spent = spentLast24h();
        return paused || spent >= dailyLimitWei ? 0 : dailyLimitWei - spent;
    }

    // ---------------------------------------------------------------- internal

    function _setAgent(address agent_, bytes32 agentPqKeyCommitment_) private {
        if (agent_ == address(0)) revert InvalidAddress();
        if (agent_ == owner || agent_ == checker) revert AgentCannotControlRules();
        if (agentPqKeyCommitment_ == bytes32(0)) revert MissingEvidence();
        agent = agent_;
        agentPqKeyCommitment = agentPqKeyCommitment_;
        emit AgentChanged(agent_, agentPqKeyCommitment_);
    }

    function _setChecker(address checker_) private {
        if (checker_ == address(0)) revert InvalidAddress();
        if (checker_ == agent) revert AgentCannotControlRules();
        checker = checker_;
        emit CheckerChanged(checker_);
    }

    function _setLimits(uint256 maxPerTxWei_, uint256 dailyLimitWei_) private {
        if (maxPerTxWei_ == 0 || maxPerTxWei_ > type(uint192).max || dailyLimitWei_ < maxPerTxWei_) {
            revert InvalidLimit();
        }
        maxPerTxWei = maxPerTxWei_;
        dailyLimitWei = dailyLimitWei_;
        emit LimitsChanged(maxPerTxWei_, dailyLimitWei_);
    }

    function _setRecipient(address recipient, bool allowed) private {
        if (recipient == address(0) || (allowed && recipient == agent)) revert InvalidAddress();
        allowedRecipients[recipient] = allowed;
        emit RecipientChanged(recipient, allowed);
    }

    function _isCheckerSignature(bytes32 hash, bytes calldata signature) private view returns (bool) {
        address c = checker;
        if (signature.length == 65) {
            bytes32 r = bytes32(signature[0:32]);
            bytes32 s = bytes32(signature[32:64]);
            uint8 v = uint8(signature[64]);
            if (uint256(s) <= SECP256K1_HALF_N && ecrecover(hash, v, r, s) == c) return true; // c is never zero
        }
        if (c.code.length == 0) return false;
        (bool ok, bytes memory out) = c.staticcall(abi.encodeCall(IERC1271.isValidSignature, (hash, signature)));
        return ok && out.length >= 32 && abi.decode(out, (bytes32)) == bytes32(IERC1271.isValidSignature.selector);
    }

    /// @dev Bounded per call. Entries left behind only make the limit stricter, never looser.
    function _pruneExpiredSpends() private {
        uint256 head = spendHead;
        uint256 end = spends.length;
        if (end > head + MAX_PRUNE_PER_CALL) end = head + MAX_PRUNE_PER_CALL;
        uint256 expired;
        while (head < end && uint256(spends[head].timestamp) + WINDOW_SECONDS <= block.timestamp) {
            expired += spends[head].amountWei;
            delete spends[head];
            ++head;
        }
        if (expired > 0) {
            spendHead = head;
            spentInWindow -= expired;
        }
    }
}
