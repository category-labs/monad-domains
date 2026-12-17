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
/// @dev An upgrade must keep the storage layout and only append to it. What the constructor
/// sets (the EIP-712 name and version, the slot number probe) belongs to the implementation.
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
    /// @notice HPKE identifiers (RFC 9180 registries) of the algorithms in the suites the hub
    /// takes keys for: X25519 or ML-KEM-768 as the KEM, each with HKDF-SHA256 and AES-128-GCM.
    uint16 public constant KEM_X25519_HKDF_SHA256 = 0x0020;
    uint16 public constant KEM_ML_KEM_768 = 0x0041;
    uint16 public constant KDF_HKDF_SHA256 = 0x0001;
    uint16 public constant AEAD_AES_128_GCM = 0x0001;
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
    /// @notice Gas an encryption key's delivery needs per storage word the spoke writes for it,
    /// beyond its payload: a new word each.
    uint256 public constant ENCRYPTION_KEY_GAS_PER_WORD = 32_000;
    /// @notice Most gas each domain may sell per L1 block, across sequencing and messages.
    uint256 public constant DOMAIN_BLOCK_GAS_LIMIT = 150_000_000;
    /// @notice Most input queue words each domain's inputs may take per L1 block: a tenth of
    /// the queue, about 0.4 MB.
    uint256 public constant DOMAIN_BLOCK_WORD_LIMIT = InputQueue.CAPACITY / 10;
    /// @notice Contract that returns the L1 block's slot number (EIP-7843), or fails on an L1
    /// revision without one.
    address public immutable SLOT_NUMBER_PROBE;

    /// @dev A domain's registration. Its per-input state lives in the first page of its input
    /// queue, with copies of the checkpoint interval and the period limit for sequencing, and
    /// the id of its latest encryption key.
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
        /// @dev Every encryption key the domain has had, by id; the latest id is in the queue's
        /// config word.
        mapping(uint32 keyId => MessageLib.EncryptionKey key) encryptionKeys;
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
    /// @notice Number of allowlist updates sent to each domain; the nonce the next one must carry.
    mapping(uint64 domainChainId => uint256 nonce) public allowlistNonces;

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
        MessageLib.EncryptionKey calldata encryptionKey,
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
        require(encryptionKey.id == 1, InvalidEncryptionKeyId(1));
        _requireValidEncryptionKey(encryptionKey);

        uint256 queueConfig = InputQueue.storeConfig(queue, checkpointInterval, maxUnattestedPeriods_, 1);
        // The registering L1 block is the domain's block 0.
        InputQueue.storeLatest(queue, InputQueue.openLatest(uint64(block.number), 0));
        InputQueue.State memory state;
        _openBlock(queue, state, queueConfig, 0, 0);
        InputQueue.storeState(queue, state);
        // The first checkpoint is the first scheduled height that covers the registering block.
        // forge-lint: disable-next-line(divide-before-multiply)
        domainBlockNumbers[domainChainId] = uint64((block.number - 1) / checkpointInterval * checkpointInterval);

        DomainConfig storage config = _configs[domainChainId];
        config.checkpointInterval = checkpointInterval;
        config.maxUnattestedPeriods = maxUnattestedPeriods_;
        config.feeRecipient = feeRecipient;
        config.quorum = quorum;
        config.encryptionKeys[1] = encryptionKey;
        for (uint256 i = 0; i < validators.length; i++) {
            address validator = validators[i];
            require(validator != address(0), ZeroValidator());
            require(!config.isValidator[validator], DuplicateValidator(validator));
            config.isValidator[validator] = true;
            config.validators.push(validator);
        }

        emit DomainRegistered(domainChainId, feeRecipient, checkpointInterval);
        emit EncryptionKeyRegistered(domainChainId, encryptionKey);
    }

    function encryptionPubKeyLength(uint16 kem, uint16 kdf, uint16 aead) public pure returns (uint256) {
        if (kdf != KDF_HKDF_SHA256 || aead != AEAD_AES_128_GCM) return 0;
        if (kem == KEM_X25519_HKDF_SHA256) return 32;
        if (kem == KEM_ML_KEM_768) return 1184;
        return 0;
    }

    /// @dev Reverts unless the hub takes keys for `key`'s suite and `key` has that suite's
    /// public key length. Nothing beyond the length is checked, except that an X25519 key is
    /// not all zero.
    function _requireValidEncryptionKey(MessageLib.EncryptionKey calldata key) internal pure {
        uint256 length = encryptionPubKeyLength(key.kem, key.kdf, key.aead);
        require(length != 0, UnsupportedEncryptionSuite(key.kem, key.kdf, key.aead));
        require(key.publicKey.length == length, InvalidEncryptionPubKey());
        require(key.kem != KEM_X25519_HKDF_SHA256 || bytes32(key.publicKey) != 0, InvalidEncryptionPubKey());
    }

    function isDomainRegistered(uint64 domainChainId) public view returns (bool) {
        return InputQueue.loadConfig(InputQueue.base(domainChainId)) != 0;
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

    function latestEncryptionKeys(uint64 domainChainId) external view returns (MessageLib.EncryptionKey memory) {
        return _configs[domainChainId].encryptionKeys[_latestEncryptionKeyId(domainChainId)];
    }

    function encryptionKeys(uint64 domainChainId, uint32 keyId)
        external
        view
        returns (MessageLib.EncryptionKey memory)
    {
        return _configs[domainChainId].encryptionKeys[keyId];
    }

    /// @dev Zero for an unregistered domain.
    function _latestEncryptionKeyId(uint64 domainChainId) internal view returns (uint32) {
        return InputQueue.latestEncryptionKeyId(InputQueue.loadConfig(InputQueue.base(domainChainId)));
    }

    /// @dev Reverts unless `keyId` is one of the domain's keys, given its queue's config word.
    function _requireKnownKey(uint64 domainChainId, uint256 config, uint32 keyId) internal pure {
        require(
            keyId != 0 && keyId <= InputQueue.latestEncryptionKeyId(config),
            UnknownEncryptionKey(domainChainId, keyId)
        );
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
        require(checkpointInterval != 0, DomainNotRegistered(domainChainId));
        {
            uint64 latestBlockNumber = domainBlockNumbers[domainChainId];
            require(domainBlockNumber > latestBlockNumber, StaleBlockNumber(latestBlockNumber));
        }
        require(domainBlockNumber < block.number, BlockNumberNotInPast(block.number));
        require(domainBlockNumber % checkpointInterval == 0, BlockNumberOffSchedule(checkpointInterval));

        bytes32 digest = stateTransitionDigest(domainChainId, domainBlockNumber, newBlockHash, domainAnchor);
        address signer = ECDSA.recoverCalldata(digest, signature);
        require(config.isValidator[signer], NotValidator(signer));
        require(!hasVotedFor[digest][signer], AlreadyVoted(signer));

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
        require(!relayedDomainMessages[message.sourceChainId][messageHash], MessageAlreadyRelayed());
        require(domainAnchors[message.sourceChainId][anchor], UnknownAnchor());
        require(MerkleProof.verifyCalldata(proof, anchor, messageHash), InvalidProof());
        relayedDomainMessages[message.sourceChainId][messageHash] = true;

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
        if (!success) failedDomainMessages[message.sourceChainId][messageHash] = true;
        emit DomainMessageRelayed(
            message.sourceChainId, messageHash, message.from, message.to, message.sourceNonce, success
        );
    }

    function retryDomainMessage(MessageLib.DomainMessage memory message) external {
        require(message.destinationChainId == block.chainid, RetryOnDestinationDomain());
        bytes32 messageHash = MessageLib.hashDomainMessage(message, block.chainid, address(this));
        require(failedDomainMessages[message.sourceChainId][messageHash], NotFailedMessage());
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
        _requireKnownKey(
            domainChainId, config, rlpTx.length < MessageLib.KEY_ID_LENGTH ? 0 : uint32(bytes4(rlpTx[:4]))
        );
        uint256 minFee = minSequencingFee(rlpTx.length);
        require(msg.value >= minFee, SequencingFeeTooLow(minFee));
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

    function minEncryptionKeyFee(uint256 dataLength, uint256 keyLength) public pure returns (uint256) {
        // The spoke writes the word holding the id and the suite, the key's length word and the
        // key itself.
        uint256 words = 2 + (keyLength + 31) / 32;
        return minDeliveryFee(dataLength) + ENCRYPTION_KEY_GAS_PER_WORD * words * DOMAIN_GAS_PRICE;
    }

    function sendEncryptionKey(uint64 domainChainId, uint64 keyChainId) external payable {
        uint32 keyId = _latestEncryptionKeyId(keyChainId);
        // Every registered domain has a key.
        require(keyId != 0, DomainNotRegistered(keyChainId));
        MessageLib.EncryptionKey memory key = _configs[keyChainId].encryptionKeys[keyId];
        bytes memory data = MessageLib.encodeEncryptionKey(keyChainId, key);
        uint256 minFee = minEncryptionKeyFee(data.length, key.publicKey.length);
        require(msg.value >= minFee, DeliveryFeeTooLow(minFee));
        // The hub itself is the sender, which is how the spoke recognizes the hub's own messages.
        _sendL1Message(domainChainId, SafeCast.toUint64(block.chainid), address(this), DOMAIN_SPOKE, data, msg.value);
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
        accruedFees[domainChainId] += fee;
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
        _requireKnownKey(domainChainId, config, MessageLib.keyIdOf(ciphertext));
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
        accruedFees[domainChainId] += fee;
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
        DomainConfig storage config = _configs[domainChainId];
        uint256 quorum = config.quorum;
        require(quorum != 0, DomainNotRegistered(domainChainId));
        uint256 nonce = allowlistNonces[domainChainId]++;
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
        address recipient = _configs[domainChainId].feeRecipient;
        // Registration rejects a zero fee recipient.
        require(recipient != address(0), DomainNotRegistered(domainChainId));
        uint256 amount = accruedFees[domainChainId];
        accruedFees[domainChainId] = 0;
        bool success = LowLevelCall.callNoReturn(recipient, amount, "");
        require(success, FeeTransferFailed(recipient, amount));
        emit FeesWithdrawn(domainChainId, recipient, amount);
    }
}
