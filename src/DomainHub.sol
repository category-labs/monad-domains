// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.24;

import {SafeCast} from "@openzeppelin/contracts/utils/math/SafeCast.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";
import {LowLevelCall} from "@openzeppelin/contracts/utils/LowLevelCall.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";
import {OwnableUpgradeable} from "@openzeppelin/contracts-upgradeable/access/OwnableUpgradeable.sol";
import {IDomainHub} from "./interfaces/IDomain.sol";
import {IDomainMessageReceiver} from "./interfaces/IDomainMessageReceiver.sol";
import {MessageLib} from "./libraries/MessageLib.sol";
import {InputQueue} from "./libraries/InputQueue.sol";

/// @notice Implementation behind the hub's ERC-1967 proxy (UUPS): the proxy's address is the
/// hub's and its storage holds the hub's state. The owner replaces the implementation with
/// `upgradeToAndCall`.
/// @dev An upgrade must keep the storage layout and only append to it. What the constructor
/// sets (the EIP-712 name and version, the slot number probe) belongs to the implementation.
contract DomainHub is IDomainHub, EIP712, OwnableUpgradeable, UUPSUpgradeable {
    /// @notice The constructor could not deploy the slot number probe.
    error SlotNumberProbeNotDeployed();

    /// @notice EIP-712 type of the digest a validator signs to approve a state transition.
    bytes32 public constant STATE_TRANSITION_TYPEHASH = keccak256(
        "StateTransition(uint64 domainChainId,uint256 stateNonce,uint64 domainBlockNumber,bytes32 newBlockHash,bytes32 domainAnchor)"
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

    /// @dev Registration of each domain, by chain id.
    mapping(uint64 domainChainId => DomainConfig config) internal _configs;
    /// @notice Latest attested block hash of each domain: of its last block at or before the
    /// attested checkpoint. The hash commits to the domain's state root and to its earlier blocks.
    mapping(uint64 domainChainId => bytes32 blockHash) public blockHashes;
    /// @notice Attested batch roots of domain-origin messages, by source domain.
    mapping(uint64 domainChainId => mapping(bytes32 anchor => bool attested)) public domainAnchors;
    /// @notice Domain-origin messages already relayed, by source domain.
    mapping(uint64 sourceChainId => mapping(bytes32 messageHash => bool relayed)) public relayedDomainMessages;
    /// @notice L1 callbacks that failed and await a successful retry, by source domain.
    mapping(uint64 sourceChainId => mapping(bytes32 messageHash => bool failed)) public failedDomainMessages;
    /// @notice Monotonic per-domain transition counter bound into every digest, so a round's
    /// signatures cannot be replayed against a later transition.
    mapping(uint64 domainChainId => uint256 stateNonce) public stateNonces;
    /// @notice L1 block number of the latest attested block hash, not the input queue's domain
    /// block number; strictly increasing. Starts at the last scheduled height below the
    /// registering L1 block.
    mapping(uint64 domainChainId => uint64 blockNumber) public domainBlockNumbers;
    /// @notice Votes accumulated for a proposal, keyed by its `stateTransitionDigest`.
    mapping(bytes32 digest => uint256 votes) public stateVotes;
    /// @notice Whether a validator has already voted for a proposal digest.
    mapping(bytes32 digest => mapping(address validator => bool voted)) public hasVotedFor;
    /// @notice Fees each domain has collected and its fee recipient has not yet been paid.
    /// @dev Paying a fee only adds to this: the recipient is not called until `withdrawFees`, so
    /// it cannot make a sequencing or message call revert.
    mapping(uint64 domainChainId => uint256 fees) public accruedFees;

    constructor() EIP712("MonadDomainHub", "1") {
        // Runtime `SLOTNUM PUSH0 MSTORE PUSH1 32 PUSH0 RETURN` behind the init code that
        // returns it: Solidity has no builtin for the opcode.
        bytes memory initCode = hex"664b5f5260205ff35f5260076019f3";
        address probe;
        assembly ("memory-safe") {
            probe := create(0, add(initCode, 32), mload(initCode))
        }
        if (probe == address(0)) revert SlotNumberProbeNotDeployed();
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

    function registerDomain(
        uint64 domainChainId,
        address[] calldata validators,
        uint256 quorum,
        address feeRecipient,
        bytes calldata encryptionPubKey,
        uint64 checkpointInterval,
        uint8 maxUnattestedPeriods_
    ) external {
        if (domainChainId == block.chainid) revert L1ChainIdNotAllowed();
        uint256 queue = InputQueue.base(domainChainId);
        if (InputQueue.load(queue, InputQueue.CONFIG) != 0) revert DomainAlreadyRegistered();
        if (quorum == 0) revert ZeroQuorum();
        if (quorum > validators.length) revert QuorumExceedsValidators();
        // Two disjoint groups of validators can then never both reach the quorum.
        if (2 * quorum <= validators.length) revert QuorumNotMajority();
        if (feeRecipient == address(0)) revert ZeroFeeRecipient();
        if (checkpointInterval == 0) revert ZeroCheckpointInterval();
        if (maxUnattestedPeriods_ == 0 || maxUnattestedPeriods_ > InputQueue.MAX_PERIODS) {
            revert InvalidMaxUnattestedPeriods(InputQueue.MAX_PERIODS);
        }
        // All zero is not a usable X25519 public key. The length check above bounds the cast to 32 bytes.
        // forge-lint: disable-next-line(unsafe-typecast)
        if (encryptionPubKey.length != ENCRYPTION_PUB_KEY_LENGTH || bytes32(encryptionPubKey) == 0) {
            revert InvalidEncryptionPubKey();
        }

        uint256 queueConfig = (uint256(maxUnattestedPeriods_) << 64) | checkpointInterval;
        InputQueue.store(queue, InputQueue.CONFIG, queueConfig);
        // The registering L1 block is the domain's block 0.
        // forge-lint: disable-next-line(unsafe-typecast)
        InputQueue.store(queue, InputQueue.LATEST, uint256(uint64(block.number)) << 64);
        InputQueue.State memory state;
        _openBlock(queue, state, queueConfig, 0, 0);
        InputQueue.storeState(queue, state);
        // The first checkpoint is the first scheduled height that covers the registering block.
        // forge-lint: disable-next-line(divide-before-multiply,unsafe-typecast)
        domainBlockNumbers[domainChainId] = uint64((block.number - 1) / checkpointInterval * checkpointInterval);

        DomainConfig storage config = _configs[domainChainId];
        config.checkpointInterval = checkpointInterval;
        config.maxUnattestedPeriods = maxUnattestedPeriods_;
        config.feeRecipient = feeRecipient;
        config.quorum = quorum;
        config.encryptionPubKey = encryptionPubKey;
        for (uint256 i = 0; i < validators.length; i++) {
            address validator = validators[i];
            // Every validator must be nonzero and distinct; reject the whole registration otherwise.
            // forge-lint: disable-start(require-revert-in-loop)
            if (validator == address(0)) revert ZeroValidator();
            if (config.isValidator[validator]) revert DuplicateValidator(validator);
            // forge-lint: disable-end(require-revert-in-loop)
            config.isValidator[validator] = true;
            config.validators.push(validator);
        }

        emit DomainRegistered(domainChainId, feeRecipient, checkpointInterval);
        emit EncryptionPubKeyRegistered(domainChainId, encryptionPubKey);
    }

    function isDomainRegistered(uint64 domainChainId) external view returns (bool) {
        return _queueConfig(domainChainId) != 0;
    }

    function getValidators(uint64 domainChainId) external view returns (address[] memory) {
        return _configs[domainChainId].validators;
    }

    function quorums(uint64 domainChainId) external view returns (uint256) {
        return _configs[domainChainId].quorum;
    }

    function feeRecipients(uint64 domainChainId) external view returns (address) {
        return _configs[domainChainId].feeRecipient;
    }

    function checkpointIntervals(uint64 domainChainId) external view returns (uint64) {
        return _configs[domainChainId].checkpointInterval;
    }

    function maxUnattestedPeriods(uint64 domainChainId) external view returns (uint8) {
        return _configs[domainChainId].maxUnattestedPeriods;
    }

    /// @dev `zero(184) | maxUnattestedPeriods(8) | checkpointInterval(64)`; zero for an
    /// unregistered domain.
    function _queueConfig(uint64 domainChainId) internal view returns (uint256) {
        return InputQueue.load(InputQueue.base(domainChainId), InputQueue.CONFIG);
    }

    function encryptionPubKeys(uint64 domainChainId) external view returns (bytes memory) {
        return _configs[domainChainId].encryptionPubKey;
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
                    stateNonces[domainChainId],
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
        DomainConfig storage config = _configs[domainChainId];
        uint64 checkpointInterval = config.checkpointInterval;
        if (checkpointInterval == 0) revert DomainNotRegistered(domainChainId);
        {
            uint64 latestBlockNumber = domainBlockNumbers[domainChainId];
            if (domainBlockNumber <= latestBlockNumber) revert StaleBlockNumber(latestBlockNumber);
        }
        if (domainBlockNumber >= block.number) revert BlockNumberNotInPast(block.number);
        if (domainBlockNumber % checkpointInterval != 0) {
            revert BlockNumberOffSchedule(checkpointInterval);
        }

        bytes32 digest = stateTransitionDigest(domainChainId, domainBlockNumber, newBlockHash, domainAnchor);
        address signer = ECDSA.recoverCalldata(digest, signature);
        if (!config.isValidator[signer]) revert NotValidator(signer);
        if (hasVotedFor[digest][signer]) revert AlreadyVoted(signer);

        hasVotedFor[digest][signer] = true;
        uint256 votes = ++stateVotes[digest];
        emit StateSignatureSubmitted(domainChainId, signer, domainBlockNumber, newBlockHash, domainAnchor, votes);

        // Advance exactly once, when the vote count first reaches quorum. The subsequent
        // stateNonce bump changes the digest, so this proposal can never be revisited.
        if (votes == config.quorum) {
            uint256 nonce = stateNonces[domainChainId]++;
            blockHashes[domainChainId] = newBlockHash;
            if (domainAnchor != bytes32(0)) domainAnchors[domainChainId][domainAnchor] = true;
            domainBlockNumbers[domainChainId] = domainBlockNumber;
            // The attested state covers every input up to this height: stop holding them.
            uint256 queue = InputQueue.base(domainChainId);
            // Bits 64..127 of `LATEST` hold the latest L1 block number.
            // forge-lint: disable-next-line(unsafe-typecast)
            uint64 latestL1Block = uint64(InputQueue.load(queue, InputQueue.LATEST) >> 64);
            InputQueue.release(
                queue, domainBlockNumber / checkpointInterval, _period(latestL1Block, checkpointInterval)
            );
            emit DomainStateUpdated(domainChainId, nonce, domainBlockNumber, newBlockHash, domainAnchor);
        }
    }

    // ---------------------------------------------------------------------
    // Delivery of domain messages
    // ---------------------------------------------------------------------

    function relayDomainMessage(MessageLib.DomainMessage calldata message, bytes32 anchor, bytes32[] calldata proof)
        external
        payable
        returns (bool success)
    {
        if (message.sourceChainId == message.destinationChainId) revert SameDomain();
        if (_queueConfig(message.sourceChainId) == 0) revert DomainNotRegistered(message.sourceChainId);
        bool toL1 = message.destinationChainId == block.chainid;
        if (toL1) {
            if (message.to == address(0)) revert ZeroTarget();
        } else {
            // A domain-bound envelope carries only a ciphertext; the destination recovers the
            // sender and target from it.
            if (message.from != address(0)) revert EncryptedMessageWithSender();
            if (message.to != address(0)) revert EncryptedMessageWithTarget();
            if (message.salt != bytes32(0)) revert EncryptedMessageWithSalt();
        }
        bytes32 messageHash = MessageLib.hashDomainMessage(message, block.chainid, address(this));
        if (relayedDomainMessages[message.sourceChainId][messageHash]) revert MessageAlreadyRelayed();
        if (!domainAnchors[message.sourceChainId][anchor]) revert UnknownAnchor();
        if (!MerkleProof.verifyCalldata(proof, anchor, messageHash)) revert InvalidProof();
        relayedDomainMessages[message.sourceChainId][messageHash] = true;

        if (!toL1) {
            uint256 deliveryNonce = _sendEncryptedMessage(
                message.destinationChainId, message.sourceChainId, message.sourceNonce, message.data, msg.value
            );
            emit DomainMessageRouted(messageHash, message.sourceChainId, message.destinationChainId, deliveryNonce);
            return true; // Queued atomically; destination execution happens asynchronously.
        }

        if (msg.value != 0) revert UnexpectedL1CallbackFee();
        success = LowLevelCall.callNoReturn(
            message.to,
            abi.encodeCall(IDomainMessageReceiver.onDomainMessage, (message.sourceChainId, message.from, message.data))
        );
        if (!success) failedDomainMessages[message.sourceChainId][messageHash] = true;
        emit DomainMessageRelayed(
            message.sourceChainId, messageHash, message.from, message.to, message.sourceNonce, success
        );
    }

    function retryDomainMessage(MessageLib.DomainMessage calldata message) external {
        if (message.destinationChainId != block.chainid) revert RetryOnDestinationDomain();
        bytes32 messageHash = MessageLib.hashDomainMessage(message, block.chainid, address(this));
        if (!failedDomainMessages[message.sourceChainId][messageHash]) revert NotFailedMessage();
        delete failedDomainMessages[message.sourceChainId][messageHash];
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
        if (msg.value < minFee) revert SequencingFeeTooLow(minFee);
        _recordInput(queue, config, InputQueue.loadState(queue), InputQueue.TRANSACTION, msg.value, rlpTx);
        accruedFees[domainChainId] += msg.value;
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

    function sendEncryptionPubKey(uint64 domainChainId, address spoke, uint64 keyChainId) external payable {
        bytes memory encryptionPubKey = _configs[keyChainId].encryptionPubKey;
        if (encryptionPubKey.length == 0) revert NoEncryptionPubKey(keyChainId);
        // The hub itself is the sender, which is how the spoke recognizes a key message.
        _sendL1Message(
            domainChainId,
            SafeCast.toUint64(block.chainid),
            address(this),
            spoke,
            // Registration checked that a present encryption public key is 32 bytes.
            // forge-lint: disable-next-line(unsafe-typecast)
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
    ) internal returns (uint64 nonce) {
        uint256 queue = InputQueue.base(domainChainId);
        uint256 config = _registeredConfig(domainChainId, queue);
        {
            uint256 minFee = minDeliveryFee(data.length);
            if (fee < minFee) revert DeliveryFeeTooLow(minFee);
        }
        InputQueue.State memory state = InputQueue.loadState(queue);
        nonce = state.messageCount++;
        _recordInput(
            queue, config, state, InputQueue.MESSAGE, fee, abi.encodePacked(sourceChainId, from, to, nonce, data)
        );
        accruedFees[domainChainId] += fee;
        bytes32 messageHash = MessageLib.hashMessage(MessageLib.Message(sourceChainId, from, to, data, nonce));
        emit L1MessageRecorded(domainChainId, sourceChainId, from, to, data, nonce, fee, messageHash);
    }

    /// @dev Charges `fee`, assigns the next delivery nonce of `domainChainId` (shared with
    /// `sendL1Message`), records the ciphertext for the destination client to open and deliver
    /// and holds the fee for the domain's fee recipient.
    function _sendEncryptedMessage(
        uint64 domainChainId,
        uint64 sourceChainId,
        uint256 sourceNonce,
        bytes calldata ciphertext,
        uint256 fee
    ) internal returns (uint64 nonce) {
        uint256 queue = InputQueue.base(domainChainId);
        uint256 config = _registeredConfig(domainChainId, queue);
        if (_configs[domainChainId].encryptionPubKey.length == 0) revert NoEncryptionPubKey(domainChainId);
        {
            uint256 minFee = minDeliveryFee(ciphertext.length);
            if (fee < minFee) revert DeliveryFeeTooLow(minFee);
        }
        InputQueue.State memory state = InputQueue.loadState(queue);
        nonce = state.messageCount++;
        _recordInput(
            queue,
            config,
            state,
            InputQueue.ENCRYPTED_MESSAGE,
            fee,
            abi.encodePacked(sourceChainId, SafeCast.toUint64(sourceNonce), nonce, ciphertext)
        );
        accruedFees[domainChainId] += fee;
        emit EncryptedMessageRecorded(domainChainId, sourceChainId, sourceNonce, ciphertext, nonce, fee);
    }

    function l1MessageCounts(uint64 domainChainId) external view returns (uint256) {
        return InputQueue.loadState(InputQueue.base(domainChainId)).messageCount;
    }

    // ---------------------------------------------------------------------
    // Input queue
    // ---------------------------------------------------------------------

    /// @dev The config word of `queue`, the queue of `domainChainId`, which must be registered.
    function _registeredConfig(uint64 domainChainId, uint256 queue) internal view returns (uint256 config) {
        config = InputQueue.load(queue, InputQueue.CONFIG);
        if (config == 0) revert DomainNotRegistered(domainChainId);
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
        uint256 latest = InputQueue.load(queue, InputQueue.LATEST);
        uint256 gasSold = latest >> 192;
        uint256 inputWords = (latest >> 128) & type(uint64).max;
        // Unpack `l1BlockNumber(64) | domainBlockNumber(64)` from `LATEST` and store `block.number`.
        // forge-lint: disable-start(unsafe-typecast)
        if (uint64(latest >> 64) != block.number) {
            uint64 domainBlockNumber = uint64(latest) + 1;
            _openBlock(queue, state, config, uint64(latest >> 64), domainBlockNumber);
            latest = (uint256(uint64(block.number)) << 64) | domainBlockNumber;
            gasSold = 0;
            inputWords = 0;
        }
        // forge-lint: disable-end(unsafe-typecast)
        gasSold += fee / DOMAIN_GAS_PRICE;
        if (gasSold > DOMAIN_BLOCK_GAS_LIMIT) revert DomainBlockGasLimitExceeded(gasSold, DOMAIN_BLOCK_GAS_LIMIT);
        inputWords += InputQueue.inputWords(payload.length);
        if (inputWords > DOMAIN_BLOCK_WORD_LIMIT) {
            revert DomainBlockSizeLimitExceeded(inputWords, DOMAIN_BLOCK_WORD_LIMIT);
        }
        InputQueue.store(
            queue, InputQueue.LATEST, (gasSold << 192) | (inputWords << 128) | (latest & type(uint128).max)
        );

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
        // `config` packs `maxUnattestedPeriods(8) | checkpointInterval(64)`; `block.number` fits in 64 bits.
        // forge-lint: disable-start(unsafe-typecast)
        uint64 checkpointInterval = uint64(config);
        uint64 period = _period(uint64(block.number), checkpointInterval);
        if (state.head == state.tail || period != _period(previousL1Block, checkpointInterval)) {
            InputQueue.openPeriod(queue, state, period, uint8(config >> 64));
        }
        // forge-lint: disable-end(unsafe-typecast)
        // The probe fails on an L1 revision without slot numbers, taking the gas it was given.
        uint56 slotNumber = 0;
        // The immutable probe deployed by the constructor returns one word or reverts.
        // forge-lint: disable-next-line(return-bomb)
        (bool success, bytes memory result) = SLOT_NUMBER_PROBE.staticcall{gas: 200}("");
        // The probe returns a 32-byte word; the queue header stores its low 56 bits.
        // forge-lint: disable-next-line(unsafe-typecast)
        if (success && result.length == 32) slotNumber = uint56(uint256(bytes32(result)));
        InputQueue.pushBlock(queue, state, InputQueue.blockHeader(domainBlockNumber, slotNumber), block.prevrandao);
    }

    /// @dev The checkpoint period of an L1 block: the first scheduled checkpoint at or above it.
    function _period(uint64 l1BlockNumber, uint64 checkpointInterval) internal pure returns (uint64) {
        // With `checkpointInterval >= 1`, the quotient never exceeds `l1BlockNumber` (a `uint64`).
        // forge-lint: disable-next-line(unsafe-typecast)
        return uint64((uint256(l1BlockNumber) + checkpointInterval - 1) / checkpointInterval);
    }

    function blockGas(uint64 domainChainId) external view returns (uint64 blockNumber, uint192 gasSold) {
        uint256 latest = InputQueue.load(InputQueue.base(domainChainId), InputQueue.LATEST);
        // Unpack `gasSold(64)` and `l1BlockNumber(64)` from `LATEST`.
        // forge-lint: disable-next-line(unsafe-typecast)
        return (uint64(latest >> 64), uint192(latest >> 192));
    }

    function latestDomainBlock(uint64 domainChainId)
        external
        view
        returns (uint64 l1BlockNumber, uint64 domainBlockNumber)
    {
        uint256 latest = InputQueue.load(InputQueue.base(domainChainId), InputQueue.LATEST);
        // Unpack `l1BlockNumber(64)` and `domainBlockNumber(64)` from `LATEST`.
        // forge-lint: disable-next-line(unsafe-typecast)
        return (uint64(latest >> 64), uint64(latest));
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
        address recipient = _configs[domainChainId].feeRecipient;
        // Registration rejects a zero fee recipient.
        if (recipient == address(0)) revert DomainNotRegistered(domainChainId);
        uint256 amount = accruedFees[domainChainId];
        accruedFees[domainChainId] = 0;
        // Only the registered recipient can receive this balance.
        // forge-lint: disable-next-line(arbitrary-send-eth)
        (bool success,) = recipient.call{value: amount}("");
        if (!success) revert FeeTransferFailed(recipient, amount);
        emit FeesWithdrawn(domainChainId, recipient, amount);
    }
}
