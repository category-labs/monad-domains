// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.27;

import {SafeCast} from "@openzeppelin/contracts/utils/math/SafeCast.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";
import {LowLevelCall} from "@openzeppelin/contracts/utils/LowLevelCall.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";
import {OwnableUpgradeable} from "@openzeppelin/contracts-upgradeable/access/OwnableUpgradeable.sol";
import {IDomainHub, DOMAIN_SPOKE} from "./interfaces/IDomain.sol";
import {IDomainMessageReceiver} from "./interfaces/IDomainMessageReceiver.sol";
import {MessageLib} from "./libraries/MessageLib.sol";
import {InputQueue} from "./libraries/InputQueue.sol";

/// @notice Implementation behind the hub's ERC-1967 proxy (UUPS): the proxy's address is the
/// hub's and its storage holds the hub's state. The owner replaces the implementation with
/// `upgradeToAndCall`.
/// @dev Hub state lives in an ERC-7201 namespace (`DomainHubStorage`), isolating upgrades from
/// inherited storage slots. An upgrade must keep the layout and only append to it. What the
/// constructor sets (the EIP-712 name and version, the slot number probe) belongs to the
/// implementation.
contract DomainHub is IDomainHub, EIP712, OwnableUpgradeable, UUPSUpgradeable {
    /// @notice The constructor could not deploy the slot number probe.
    error SlotNumberProbeNotDeployed();

    /// @notice EIP-712 type of the digest a validator signs to approve a state transition.
    bytes32 public constant STATE_TRANSITION_TYPEHASH = keccak256(
        "StateTransition(uint64 domainChainId,uint256 stateNonce,uint64 domainBlockNumber,bytes32 newBlockHash,bytes32 domainAnchor)"
    );
    /// @notice EIP-712 type of the digest a validator signs to approve an allowlist update.
    bytes32 public constant ALLOWLIST_UPDATE_TYPEHASH = keccak256(
        "AllowlistUpdate(uint64 domainChainId,uint256 nonce,uint8 list,bool enforced,address[] added,address[] removed)"
    );
    /// @notice Length of an X25519 public key: the only accepted encryption public key encoding.
    uint256 public constant ENCRYPTION_PUB_KEY_LENGTH = 32;
    /// @notice Price of one unit of domain gas, in wei; mirrored by the execution client.
    uint256 public constant DOMAIN_GAS_PRICE = 50 gwei;
    /// @notice Gas every sequenced transaction must buy: a transaction's intrinsic gas.
    uint256 public constant SEQUENCING_BASE_GAS = 21_000;
    /// @notice Gas a sequenced transaction must buy per payload byte: the calldata floor
    /// (EIP-7623) of a zero byte.
    uint256 public constant SEQUENCING_GAS_PER_BYTE = 10;
    /// @notice Gas a delivery needs beyond its payload to run or be recorded as failed: the
    /// system transaction's intrinsic gas, the spoke's own work and its reserve.
    uint256 public constant DELIVERY_BASE_GAS = 200_000;
    /// @notice Gas a delivery needs per payload byte: the calldata floor (EIP-7623) and the
    /// spoke's copies.
    uint256 public constant DELIVERY_GAS_PER_BYTE = 48;
    /// @notice Gas an allowlist update's delivery needs per account it adds or removes, beyond
    /// its payload: the spoke's storage write for a new account.
    uint256 public constant ALLOWLIST_GAS_PER_ACCOUNT = 32_000;
    /// @notice Most gas each domain may sell per L1 block, across sequencing and messages.
    uint256 public constant DOMAIN_BLOCK_GAS_LIMIT = 150_000_000;
    /// @notice Most input queue words each domain's inputs may take per L1 block: a tenth of
    /// the queue, about 0.4 MB.
    uint256 public constant DOMAIN_BLOCK_WORD_LIMIT = InputQueue.CAPACITY / 10;
    /// @notice Contract that returns the L1 block's slot number (EIP-7843), or fails on an L1
    /// revision without one.
    address public immutable SLOT_NUMBER_PROBE;

    /// @dev A domain's registration. Its per-input state lives in the first page of its input
    /// queue, with copies of the checkpoint interval and the period limit for sequencing.
    struct DomainConfig {
        /// @dev Attested block numbers must be multiples of this interval.
        uint64 checkpointInterval;
        /// @dev Checkpoint periods that may be unattested before the domain stops accepting
        /// inputs.
        uint8 maxUnattestedPeriods;
        /// @dev Paid the domain's accrued fees by `withdrawFees`.
        address feeRecipient;
        /// @dev Distinct validator signatures required to advance the state: more than half
        /// of the validators.
        uint256 quorum;
        address[] validators;
        /// @dev X25519 public key domain transactions and messages from other domains are
        /// encrypted to.
        bytes encryptionPubKey;
        mapping(address account => bool) isValidator;
    }

    /// @dev Hub state isolated in an ERC-7201 namespace.
    /// @custom:storage-location erc7201:monad.domains.storage.DomainHub
    struct DomainHubStorage {
        /// @dev Registration of each domain, by chain id.
        mapping(uint64 domainChainId => DomainConfig config) configs;
        /// @dev Latest attested block hash of each domain: of its last block at or before the
        /// attested checkpoint. The hash commits to the domain's state root and to its earlier
        /// blocks.
        mapping(uint64 domainChainId => bytes32 blockHash) blockHashes;
        /// @dev Attested batch roots of domain-origin messages, by source domain.
        mapping(uint64 domainChainId => mapping(bytes32 anchor => bool attested)) domainAnchors;
        /// @dev Domain-origin messages already relayed, by source domain.
        mapping(uint64 sourceChainId => mapping(bytes32 messageHash => bool relayed)) relayedDomainMessages;
        /// @dev L1 callbacks that failed and await a successful retry, by source domain.
        mapping(uint64 sourceChainId => mapping(bytes32 messageHash => bool failed)) failedDomainMessages;
        /// @dev Monotonic per-domain transition counter bound into every digest, so a round's
        /// signatures cannot be replayed against a later transition.
        mapping(uint64 domainChainId => uint256 stateNonce) stateNonces;
        /// @dev L1 block number of the latest attested block hash, not the input queue's domain
        /// block number; strictly increasing. Starts at the last scheduled height below the
        /// registering L1 block.
        mapping(uint64 domainChainId => uint64 blockNumber) domainBlockNumbers;
        /// @dev Votes accumulated for a proposal, keyed by its `stateTransitionDigest`.
        mapping(bytes32 digest => uint256 votes) stateVotes;
        /// @dev Whether a validator has already voted for a proposal digest.
        mapping(bytes32 digest => mapping(address validator => bool voted)) hasVotedFor;
        /// @dev Fees each domain has collected and its fee recipient has not yet been paid.
        /// Paying a fee only adds to this: the recipient is not called until `withdrawFees`, so
        /// it cannot make a sequencing or message call revert.
        mapping(uint64 domainChainId => uint256 fees) accruedFees;
        /// @dev Number of allowlist updates sent to each domain; the nonce the next one must
        /// carry.
        mapping(uint64 domainChainId => uint256 nonce) allowlistNonces;
    }

    // keccak256(abi.encode(uint256(keccak256("monad.domains.storage.DomainHub")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant DOMAIN_HUB_STORAGE_LOCATION =
        0x82e00bc44b5d7f541e263c2ba49ba410dd18567b57ae615ff0119e673cba0d00;

    function _getDomainHubStorage() private pure returns (DomainHubStorage storage $) {
        assembly ("memory-safe") {
            $.slot := DOMAIN_HUB_STORAGE_LOCATION
        }
    }

    constructor() EIP712("MonadDomainHub", "1") {
        // Runtime `SLOTNUM PUSH0 MSTORE PUSH1 32 PUSH0 RETURN` behind the init code that
        // returns it: Solidity has no builtin for the opcode.
        bytes memory initCode = hex"664b5f5260205ff35f5260076019f3";
        address probe;
        assembly ("memory-safe") {
            probe := create(0, add(initCode, 32), mload(initCode))
        }
        require(probe != address(0), SlotNumberProbeNotDeployed());
        SLOT_NUMBER_PROBE = probe;
        // Only a proxy takes an owner: the implementation itself stays without one.
        _disableInitializers();
    }

    /// @notice Sets the hub's owner. Called once, by the proxy's constructor.
    function initialize(address initialOwner) external initializer {
        __Ownable_init(initialOwner);
    }

    /// @dev Only the owner upgrades the hub.
    function _authorizeUpgrade(address) internal override onlyOwner {}

    // ---------------------------------------------------------------------
    // Registration
    // ---------------------------------------------------------------------

    function deriveChainId(address creator, bytes32 salt) public view returns (uint64) {
        // Every derived ID has bit 51 set, so none equals an L1 chain ID below it.
        require(block.chainid < 1 << 51, UnsupportedL1ChainId(block.chainid));
        uint256 hash = uint256(keccak256(abi.encode("mps-ID", block.chainid, address(this), creator, salt)));
        return (uint64(1) << 51) | uint48(hash);
    }

    function registerDomain(
        bytes32 salt,
        address[] calldata validators,
        uint256 quorum,
        address feeRecipient,
        bytes calldata encryptionPubKey,
        uint64 checkpointInterval,
        uint8 maxUnattestedPeriods_
    ) external returns (uint64 domainChainId) {
        domainChainId = deriveChainId(msg.sender, salt);
        uint256 queue = InputQueue.base(domainChainId);
        require(InputQueue.loadConfig(queue) == 0, DomainAlreadyRegistered());
        require(quorum != 0, ZeroQuorum());
        require(quorum <= validators.length, QuorumExceedsValidators());
        // Two disjoint groups of validators can then never both reach the quorum.
        require(2 * quorum > validators.length, QuorumNotMajority());
        require(feeRecipient != address(0), ZeroFeeRecipient());
        require(checkpointInterval != 0, ZeroCheckpointInterval());
        require(
            maxUnattestedPeriods_ != 0 && maxUnattestedPeriods_ <= InputQueue.MAX_PERIODS,
            InvalidMaxUnattestedPeriods(InputQueue.MAX_PERIODS)
        );
        // All zero is not a usable X25519 public key.
        require(
            encryptionPubKey.length == ENCRYPTION_PUB_KEY_LENGTH && bytes32(encryptionPubKey) != 0,
            InvalidEncryptionPubKey()
        );

        uint256 queueConfig = InputQueue.storeConfig(queue, checkpointInterval, maxUnattestedPeriods_);
        // The registering L1 block is the domain's block 0.
        InputQueue.storeLatest(queue, InputQueue.openLatest(uint64(block.number), 0));
        InputQueue.State memory state;
        _openBlock(queue, state, queueConfig, 0, 0);
        InputQueue.storeState(queue, state);
        DomainHubStorage storage $ = _getDomainHubStorage();
        // The first checkpoint is the first scheduled height that covers the registering block.
        // forge-lint: disable-next-line(divide-before-multiply)
        $.domainBlockNumbers[domainChainId] = uint64((block.number - 1) / checkpointInterval * checkpointInterval);

        DomainConfig storage config = $.configs[domainChainId];
        config.checkpointInterval = checkpointInterval;
        config.maxUnattestedPeriods = maxUnattestedPeriods_;
        config.feeRecipient = feeRecipient;
        config.quorum = quorum;
        config.encryptionPubKey = encryptionPubKey;
        for (uint256 i = 0; i < validators.length; i++) {
            address validator = validators[i];
            require(validator != address(0), ZeroValidator());
            require(!config.isValidator[validator], DuplicateValidator(validator));
            config.isValidator[validator] = true;
            config.validators.push(validator);
        }

        emit DomainRegistered(domainChainId, feeRecipient, checkpointInterval);
        emit EncryptionPubKeyRegistered(domainChainId, encryptionPubKey);
    }

    function isDomainRegistered(uint64 domainChainId) public view returns (bool) {
        return InputQueue.loadConfig(InputQueue.base(domainChainId)) != 0;
    }

    function getValidators(uint64 domainChainId) external view returns (address[] memory) {
        return _getDomainHubStorage().configs[domainChainId].validators;
    }

    function quorums(uint64 domainChainId) external view returns (uint256) {
        return _getDomainHubStorage().configs[domainChainId].quorum;
    }

    function feeRecipients(uint64 domainChainId) external view returns (address) {
        return _getDomainHubStorage().configs[domainChainId].feeRecipient;
    }

    function checkpointIntervals(uint64 domainChainId) external view returns (uint64) {
        return _getDomainHubStorage().configs[domainChainId].checkpointInterval;
    }

    function maxUnattestedPeriods(uint64 domainChainId) external view returns (uint8) {
        return _getDomainHubStorage().configs[domainChainId].maxUnattestedPeriods;
    }

    function encryptionPubKeys(uint64 domainChainId) external view returns (bytes memory) {
        return _getDomainHubStorage().configs[domainChainId].encryptionPubKey;
    }

    function blockHashes(uint64 domainChainId) external view returns (bytes32) {
        return _getDomainHubStorage().blockHashes[domainChainId];
    }

    function domainAnchors(uint64 domainChainId, bytes32 anchor) external view returns (bool) {
        return _getDomainHubStorage().domainAnchors[domainChainId][anchor];
    }

    function relayedDomainMessages(uint64 sourceChainId, bytes32 messageHash) external view returns (bool) {
        return _getDomainHubStorage().relayedDomainMessages[sourceChainId][messageHash];
    }

    function failedDomainMessages(uint64 sourceChainId, bytes32 messageHash) external view returns (bool) {
        return _getDomainHubStorage().failedDomainMessages[sourceChainId][messageHash];
    }

    function stateNonces(uint64 domainChainId) external view returns (uint256) {
        return _getDomainHubStorage().stateNonces[domainChainId];
    }

    function domainBlockNumbers(uint64 domainChainId) external view returns (uint64) {
        return _getDomainHubStorage().domainBlockNumbers[domainChainId];
    }

    function stateVotes(bytes32 digest) external view returns (uint256) {
        return _getDomainHubStorage().stateVotes[digest];
    }

    function hasVotedFor(bytes32 digest, address validator) external view returns (bool) {
        return _getDomainHubStorage().hasVotedFor[digest][validator];
    }

    function accruedFees(uint64 domainChainId) external view returns (uint256) {
        return _getDomainHubStorage().accruedFees[domainChainId];
    }

    function allowlistNonces(uint64 domainChainId) external view returns (uint256) {
        return _getDomainHubStorage().allowlistNonces[domainChainId];
    }

    // ---------------------------------------------------------------------
    // State attestation
    // ---------------------------------------------------------------------

    function stateTransitionDigest(
        uint64 domainChainId,
        uint64 domainBlockNumber,
        bytes32 newBlockHash,
        bytes32 domainAnchor
    ) public view returns (bytes32) {
        return _hashTypedDataV4(
            keccak256(
                abi.encode(
                    STATE_TRANSITION_TYPEHASH,
                    domainChainId,
                    _getDomainHubStorage().stateNonces[domainChainId],
                    domainBlockNumber,
                    newBlockHash,
                    domainAnchor
                )
            )
        );
    }

    function submitStateSignature(
        uint64 domainChainId,
        uint64 domainBlockNumber,
        bytes32 newBlockHash,
        bytes32 domainAnchor,
        bytes calldata signature
    ) external {
        DomainHubStorage storage $ = _getDomainHubStorage();
        DomainConfig storage config = $.configs[domainChainId];
        uint64 checkpointInterval = config.checkpointInterval;
        require(checkpointInterval != 0, DomainNotRegistered(domainChainId));
        {
            uint64 latestBlockNumber = $.domainBlockNumbers[domainChainId];
            require(domainBlockNumber > latestBlockNumber, StaleBlockNumber(latestBlockNumber));
        }
        require(domainBlockNumber < block.number, BlockNumberNotInPast(block.number));
        require(domainBlockNumber % checkpointInterval == 0, BlockNumberOffSchedule(checkpointInterval));

        uint256 votes;
        {
            bytes32 digest = stateTransitionDigest(domainChainId, domainBlockNumber, newBlockHash, domainAnchor);
            address signer = ECDSA.recoverCalldata(digest, signature);
            require(config.isValidator[signer], NotValidator(signer));
            require(!$.hasVotedFor[digest][signer], AlreadyVoted(signer));
            $.hasVotedFor[digest][signer] = true;
            votes = ++$.stateVotes[digest];
            emit StateSignatureSubmitted(domainChainId, signer, domainBlockNumber, newBlockHash, domainAnchor, votes);
        }

        // Advance exactly once, when the vote count first reaches quorum. The subsequent
        // stateNonce bump changes the digest, so this proposal can never be revisited.
        if (votes == config.quorum) {
            uint256 nonce = $.stateNonces[domainChainId]++;
            $.blockHashes[domainChainId] = newBlockHash;
            if (domainAnchor != bytes32(0)) $.domainAnchors[domainChainId][domainAnchor] = true;
            $.domainBlockNumbers[domainChainId] = domainBlockNumber;
            // The attested state covers every input up to this height: stop holding them.
            uint256 queue = InputQueue.base(domainChainId);
            uint64 latestL1Block = InputQueue.latestL1Block(InputQueue.loadLatest(queue));
            InputQueue.release(
                queue, domainBlockNumber / checkpointInterval, _period(latestL1Block, checkpointInterval)
            );
            emit DomainStateUpdated(domainChainId, nonce, domainBlockNumber, newBlockHash, domainAnchor);
        }
    }

    // ---------------------------------------------------------------------
    // Delivery of domain messages
    // ---------------------------------------------------------------------

    function relayDomainMessage(MessageLib.DomainMessage memory message, bytes32 anchor, bytes32[] calldata proof)
        external
        payable
        returns (bool success)
    {
        require(message.sourceChainId != message.destinationChainId, SameDomain());
        require(isDomainRegistered(message.sourceChainId), DomainNotRegistered(message.sourceChainId));
        bool toL1 = message.destinationChainId == block.chainid;
        if (toL1) {
            require(message.to != address(0), ZeroTarget());
        } else {
            // A domain-bound envelope carries only a ciphertext; the destination recovers the
            // sender and target from it.
            require(message.from == address(0), EncryptedMessageWithSender());
            require(message.to == address(0), EncryptedMessageWithTarget());
            require(message.salt == bytes32(0), EncryptedMessageWithSalt());
        }
        bytes32 messageHash = MessageLib.hashDomainMessage(message, block.chainid, address(this));
        DomainHubStorage storage $ = _getDomainHubStorage();
        require(!$.relayedDomainMessages[message.sourceChainId][messageHash], MessageAlreadyRelayed());
        require($.domainAnchors[message.sourceChainId][anchor], UnknownAnchor());
        require(MerkleProof.verifyCalldata(proof, anchor, messageHash), InvalidProof());
        $.relayedDomainMessages[message.sourceChainId][messageHash] = true;

        if (!toL1) {
            uint256 deliveryNonce = _sendEncryptedMessage(
                message.destinationChainId, message.sourceChainId, message.sourceNonce, message.data, msg.value
            );
            emit DomainMessageRouted(messageHash, message.sourceChainId, message.destinationChainId, deliveryNonce);
            return true; // Queued atomically; destination execution happens asynchronously.
        }

        require(msg.value == 0, UnexpectedL1CallbackFee());
        success = LowLevelCall.callNoReturn(
            message.to,
            abi.encodeCall(IDomainMessageReceiver.onDomainMessage, (message.sourceChainId, message.from, message.data))
        );
        if (!success) $.failedDomainMessages[message.sourceChainId][messageHash] = true;
        emit DomainMessageRelayed(
            message.sourceChainId, messageHash, message.from, message.to, message.sourceNonce, success
        );
    }

    function retryDomainMessage(MessageLib.DomainMessage memory message) external {
        require(message.destinationChainId == block.chainid, RetryOnDestinationDomain());
        bytes32 messageHash = MessageLib.hashDomainMessage(message, block.chainid, address(this));
        DomainHubStorage storage $ = _getDomainHubStorage();
        require($.failedDomainMessages[message.sourceChainId][messageHash], NotFailedMessage());
        delete $.failedDomainMessages[message.sourceChainId][messageHash];
        bool success = LowLevelCall.callNoReturn(
            message.to,
            abi.encodeCall(IDomainMessageReceiver.onDomainMessage, (message.sourceChainId, message.from, message.data))
        );
        if (!success) {
            revert WrappedError(
                message.to,
                IDomainMessageReceiver.onDomainMessage.selector,
                LowLevelCall.returnData(),
                abi.encodeWithSelector(RetryFailed.selector)
            );
        }
        emit DomainMessageRelayed(
            message.sourceChainId, messageHash, message.from, message.to, message.sourceNonce, true
        );
    }

    // ---------------------------------------------------------------------
    // Domain transactions: sequenced on the L1
    // ---------------------------------------------------------------------

    function minSequencingFee(uint256 payloadLength) public pure returns (uint256) {
        return (SEQUENCING_BASE_GAS + SEQUENCING_GAS_PER_BYTE * payloadLength) * DOMAIN_GAS_PRICE;
    }

    function sequenceToDomain(uint64 domainChainId, bytes calldata rlpTx) external payable {
        uint256 queue = InputQueue.base(domainChainId);
        uint256 config = _registeredConfig(domainChainId, queue);
        uint256 minFee = minSequencingFee(rlpTx.length);
        require(msg.value >= minFee, SequencingFeeTooLow(minFee));
        _recordInput(queue, config, InputQueue.loadState(queue), InputQueue.TRANSACTION, msg.value, rlpTx);
        _getDomainHubStorage().accruedFees[domainChainId] += msg.value;
        emit DomainTransactionSequenced(domainChainId, rlpTx, msg.value);
    }

    // ---------------------------------------------------------------------
    // Messaging: L1 -> domain
    // ---------------------------------------------------------------------

    function minDeliveryFee(uint256 dataLength) public pure returns (uint256) {
        return (DELIVERY_BASE_GAS + DELIVERY_GAS_PER_BYTE * dataLength) * DOMAIN_GAS_PRICE;
    }

    function sendL1Message(uint64 domainChainId, address to, bytes calldata data) external payable {
        _sendL1Message(domainChainId, SafeCast.toUint64(block.chainid), msg.sender, to, data, msg.value);
    }

    function sendEncryptionPubKey(uint64 domainChainId, uint64 keyChainId) external payable {
        bytes memory encryptionPubKey = _getDomainHubStorage().configs[keyChainId].encryptionPubKey;
        require(encryptionPubKey.length != 0, NoEncryptionPubKey(keyChainId));
        // The hub itself is the sender, which is how the spoke recognizes the hub's own messages.
        _sendL1Message(
            domainChainId,
            SafeCast.toUint64(block.chainid),
            address(this),
            DOMAIN_SPOKE,
            MessageLib.encodeEncryptionPubKey(keyChainId, bytes32(encryptionPubKey)),
            msg.value
        );
    }

    /// @dev Charges `fee` for the delivery, assigns the next delivery nonce of `domainChainId`,
    /// records the message for the domain client to deliver and holds the fee for the domain's
    /// fee recipient.
    function _sendL1Message(
        uint64 domainChainId,
        uint64 sourceChainId,
        address from,
        address to,
        bytes memory data,
        uint256 fee
    ) internal returns (uint256 nonce) {
        uint256 queue = InputQueue.base(domainChainId);
        uint256 config = _registeredConfig(domainChainId, queue);
        {
            uint256 minFee = minDeliveryFee(data.length);
            require(fee >= minFee, DeliveryFeeTooLow(minFee));
        }
        InputQueue.State memory state = InputQueue.loadState(queue);
        nonce = state.messageCount++;
        _recordInput(
            queue,
            config,
            state,
            InputQueue.MESSAGE,
            fee,
            abi.encodePacked(sourceChainId, from, to, uint64(nonce), data)
        );
        _getDomainHubStorage().accruedFees[domainChainId] += fee;
        bytes32 messageHash = MessageLib.hashMessage({
            sourceChainId: sourceChainId,
            destinationChainId: domainChainId,
            from: from,
            to: to,
            data: data,
            nonce: nonce
        });
        emit L1MessageRecorded(domainChainId, sourceChainId, from, to, data, nonce, fee, messageHash);
    }

    /// @dev Charges `fee`, assigns the next delivery nonce of `domainChainId` (shared with
    /// `sendL1Message`), records the ciphertext for the destination client to open and deliver
    /// and holds the fee for the domain's fee recipient.
    function _sendEncryptedMessage(
        uint64 domainChainId,
        uint64 sourceChainId,
        uint256 sourceNonce,
        bytes memory ciphertext,
        uint256 fee
    ) internal returns (uint256 nonce) {
        uint256 queue = InputQueue.base(domainChainId);
        uint256 config = _registeredConfig(domainChainId, queue);
        DomainHubStorage storage $ = _getDomainHubStorage();
        require($.configs[domainChainId].encryptionPubKey.length != 0, NoEncryptionPubKey(domainChainId));
        {
            uint256 minFee = minDeliveryFee(ciphertext.length);
            require(fee >= minFee, DeliveryFeeTooLow(minFee));
        }
        InputQueue.State memory state = InputQueue.loadState(queue);
        nonce = state.messageCount++;
        _recordInput(
            queue,
            config,
            state,
            InputQueue.ENCRYPTED_MESSAGE,
            fee,
            abi.encodePacked(sourceChainId, SafeCast.toUint64(sourceNonce), uint64(nonce), ciphertext)
        );
        $.accruedFees[domainChainId] += fee;
        emit EncryptedMessageRecorded(domainChainId, sourceChainId, sourceNonce, ciphertext, nonce, fee);
    }

    function l1MessageCounts(uint64 domainChainId) external view returns (uint256) {
        return InputQueue.loadState(InputQueue.base(domainChainId)).messageCount;
    }

    // ---------------------------------------------------------------------
    // Allowlists: updated by a quorum of the domain's validators
    // ---------------------------------------------------------------------

    function allowlistUpdateDigest(uint64 domainChainId, MessageLib.AllowlistUpdate calldata update)
        public
        view
        returns (bytes32)
    {
        return _hashTypedDataV4(
            keccak256(
                abi.encode(
                    ALLOWLIST_UPDATE_TYPEHASH,
                    domainChainId,
                    update.nonce,
                    update.list,
                    update.enforced,
                    keccak256(abi.encodePacked(update.added)),
                    keccak256(abi.encodePacked(update.removed))
                )
            )
        );
    }

    function minAllowlistUpdateFee(uint256 dataLength, uint256 accounts) public pure returns (uint256) {
        return minDeliveryFee(dataLength) + ALLOWLIST_GAS_PER_ACCOUNT * accounts * DOMAIN_GAS_PRICE;
    }

    function updateAllowlist(
        uint64 domainChainId,
        MessageLib.AllowlistUpdate calldata update,
        bytes[] calldata signatures
    ) external payable {
        DomainHubStorage storage $ = _getDomainHubStorage();
        DomainConfig storage config = $.configs[domainChainId];
        uint256 quorum = config.quorum;
        require(quorum != 0, DomainNotRegistered(domainChainId));
        uint256 nonce = $.allowlistNonces[domainChainId]++;
        require(update.nonce == nonce, AllowlistNonceMismatch(nonce));
        require(signatures.length >= quorum, QuorumNotReached(quorum));

        bytes32 digest = allowlistUpdateDigest(domainChainId, update);
        address previous;
        for (uint256 i = 0; i < signatures.length; i++) {
            address signer = ECDSA.recoverCalldata(digest, signatures[i]);
            require(config.isValidator[signer], NotValidator(signer));
            // Ascending signers are distinct.
            require(signer > previous, SignersNotAscending());
            previous = signer;
        }

        bytes memory data = MessageLib.encodeAllowlistUpdate(update);
        uint256 minFee = minAllowlistUpdateFee(data.length, update.added.length + update.removed.length);
        require(msg.value >= minFee, DeliveryFeeTooLow(minFee));
        _sendL1Message(domainChainId, SafeCast.toUint64(block.chainid), address(this), DOMAIN_SPOKE, data, msg.value);
    }

    // ---------------------------------------------------------------------
    // Input queue
    // ---------------------------------------------------------------------

    /// @dev The config word of `queue`, the queue of `domainChainId`, which must be registered.
    function _registeredConfig(uint64 domainChainId, uint256 queue) internal view returns (uint256 config) {
        config = InputQueue.loadConfig(queue);
        require(config != 0, DomainNotRegistered(domainChainId));
    }

    /// @dev Records one input in the domain's queue and counts its gas and its words against the
    /// domain's limits for this L1 block. The first input of an L1 block opens the domain's
    /// next block. Adding the fee to the domain's `accruedFees` is left to the caller.
    function _recordInput(
        uint256 queue,
        uint256 config,
        InputQueue.State memory state,
        uint8 kind,
        uint256 fee,
        bytes memory payload
    ) internal {
        uint256 latest = InputQueue.loadLatest(queue);
        uint64 previousL1Block = InputQueue.latestL1Block(latest);
        uint256 gasSold = fee / DOMAIN_GAS_PRICE;
        uint256 inputWords = InputQueue.inputWords(payload.length);
        if (previousL1Block != block.number) {
            uint64 domainBlockNumber = InputQueue.latestDomainBlock(latest) + 1;
            _openBlock(queue, state, config, previousL1Block, domainBlockNumber);
            latest = InputQueue.openLatest(uint64(block.number), domainBlockNumber);
        } else {
            gasSold += InputQueue.latestGasSold(latest);
            inputWords += InputQueue.latestInputWords(latest);
        }
        require(gasSold <= DOMAIN_BLOCK_GAS_LIMIT, DomainBlockGasLimitExceeded(gasSold, DOMAIN_BLOCK_GAS_LIMIT));
        require(
            inputWords <= DOMAIN_BLOCK_WORD_LIMIT, DomainBlockSizeLimitExceeded(inputWords, DOMAIN_BLOCK_WORD_LIMIT)
        );
        // The limits above keep `gasSold` and `inputWords` within 64 bits.
        // forge-lint: disable-next-line(unsafe-typecast)
        InputQueue.storeLatest(queue, InputQueue.withUsage(latest, uint64(gasSold), uint64(inputWords)));

        // The gas limit above keeps `fee` far below the 88 bits a header holds.
        InputQueue.push(queue, state, InputQueue.inputHeader(kind, fee), payload);
        InputQueue.storeState(queue, state);
    }

    /// @dev Appends the block entry of `domainBlockNumber`, derived from this L1 block. If it
    /// is the first block of its checkpoint period in the queue, the period starts at it.
    function _openBlock(
        uint256 queue,
        InputQueue.State memory state,
        uint256 config,
        uint64 previousL1Block,
        uint64 domainBlockNumber
    ) internal {
        (uint64 checkpointInterval, uint8 maxUnattestedPeriods_) = InputQueue.unpackConfig(config);
        uint64 period = _period(uint64(block.number), checkpointInterval);
        if (state.head == state.tail || period != _period(previousL1Block, checkpointInterval)) {
            InputQueue.openPeriod(queue, state, period, maxUnattestedPeriods_);
        }
        // The probe fails on an L1 revision without slot numbers, taking the gas it was given.
        uint56 slotNumber;
        (bool success, bytes memory result) = SLOT_NUMBER_PROBE.staticcall{gas: 200}("");
        if (success && result.length == 32) slotNumber = uint56(uint256(bytes32(result)));
        InputQueue.pushBlock(queue, state, InputQueue.blockHeader(domainBlockNumber, slotNumber), block.prevrandao);
    }

    /// @dev The checkpoint period of an L1 block: the first scheduled checkpoint at or above it.
    function _period(uint64 l1BlockNumber, uint64 checkpointInterval) internal pure returns (uint64) {
        return uint64((uint256(l1BlockNumber) + checkpointInterval - 1) / checkpointInterval);
    }

    function blockGas(uint64 domainChainId) external view returns (uint64 blockNumber, uint192 gasSold) {
        uint256 latest = InputQueue.loadLatest(InputQueue.base(domainChainId));
        return (InputQueue.latestL1Block(latest), InputQueue.latestGasSold(latest));
    }

    function latestDomainBlock(uint64 domainChainId)
        external
        view
        returns (uint64 l1BlockNumber, uint64 domainBlockNumber)
    {
        uint256 latest = InputQueue.loadLatest(InputQueue.base(domainChainId));
        return (InputQueue.latestL1Block(latest), InputQueue.latestDomainBlock(latest));
    }

    function primeInputQueue(uint64 domainChainId, uint256 from, uint256 count) external {
        uint256 queue = InputQueue.base(domainChainId);
        _registeredConfig(domainChainId, queue);
        InputQueue.prime(queue, from, count);
    }

    // ---------------------------------------------------------------------
    // Fees
    // ---------------------------------------------------------------------

    function withdrawFees(uint64 domainChainId) external {
        DomainHubStorage storage $ = _getDomainHubStorage();
        address recipient = $.configs[domainChainId].feeRecipient;
        // Registration rejects a zero fee recipient.
        require(recipient != address(0), DomainNotRegistered(domainChainId));
        uint256 amount = $.accruedFees[domainChainId];
        $.accruedFees[domainChainId] = 0;
        bool success = LowLevelCall.callNoReturn(recipient, amount, "");
        require(success, FeeTransferFailed(recipient, amount));
        emit FeesWithdrawn(domainChainId, recipient, amount);
    }
}
