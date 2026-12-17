// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.24;

import {IDomainAccessControl} from "./IDomainAccessControl.sol";
import {IDomainMessageReceiver} from "./IDomainMessageReceiver.sol";
import {MessageLib} from "../libraries/MessageLib.sol";

// Address of the spoke on every domain: the domain execution client puts it in the genesis state.
address constant DOMAIN_SPOKE = 0x000000000000000000446f6d61696E53706f6B65;

/// @notice L1-side hub of the domain messaging layer: the single L1 contract every domain connects
/// through. It registers domains, sequences their transactions, records L1 -> domain messages, and
/// stores the block hashes and domain-origin message anchors each domain's validators attest.
interface IDomainHub {
    event DomainRegistered(uint64 indexed domainChainId, address indexed feeRecipient, uint64 checkpointInterval);

    /// @notice A key domain transactions and messages from other domains may be encrypted to,
    /// from now on.
    event EncryptionKeyRegistered(uint64 indexed domainChainId, MessageLib.EncryptionKey key);

    /// @notice A domain's collected fees were paid to its fee recipient.
    event FeesWithdrawn(uint64 indexed domainChainId, address indexed recipient, uint256 amount);

    /// @notice One L1-sequenced domain transaction. The domain sender is recovered from the
    /// signed transaction inside `rlpTx`. `fee` is the wei paid: the transaction executes only if
    /// its gas limit is within `fee / DOMAIN_GAS_PRICE`.
    event DomainTransactionSequenced(uint64 indexed domainChainId, bytes rlpTx, uint256 fee);

    /// @notice A validator signature accepted toward a proposed transition.
    event StateSignatureSubmitted(
        uint64 indexed domainChainId,
        address indexed validator,
        uint64 domainBlockNumber,
        bytes32 newBlockHash,
        bytes32 domainAnchor,
        uint256 votes
    );

    /// @notice A quorum of validators advanced the domain to the block `newBlockHash` at
    /// `domainBlockNumber`.
    event DomainStateUpdated(
        uint64 indexed domainChainId,
        uint256 stateNonce,
        uint64 domainBlockNumber,
        bytes32 newBlockHash,
        bytes32 domainAnchor
    );

    event DomainMessageRouted(
        bytes32 indexed messageId,
        uint64 indexed sourceChainId,
        uint64 indexed destinationChainId,
        uint256 deliveryNonce
    );

    event DomainMessageRelayed(
        uint64 indexed sourceChainId,
        bytes32 indexed messageHash,
        address indexed from,
        address to,
        uint256 nonce,
        bool success
    );

    /// @notice Emitted for every recorded L1 -> domain message. This event stream and
    /// `EncryptedMessageRecorded` are the protocol's derivation source for system delivery
    /// transactions.
    event L1MessageRecorded(
        uint64 indexed domainChainId,
        uint64 sourceChainId,
        address indexed from,
        address indexed to,
        bytes data,
        uint256 nonce,
        uint256 fee,
        bytes32 messageHash
    );

    /// @notice Emitted for every encrypted domain -> domain message `relayDomainMessage`
    /// forwards. The destination client opens `ciphertext`, sealed with `sourceChainId` and
    /// `sourceNonce` bound in, into the sender, target and payload. Draws from the same nonce
    /// sequence as `L1MessageRecorded`.
    event EncryptedMessageRecorded(
        uint64 indexed domainChainId,
        uint64 indexed sourceChainId,
        uint256 sourceNonce,
        bytes ciphertext,
        uint256 nonce,
        uint256 fee
    );

    /// @notice The L1 chain ID is not below 2^51, where derived domain chain IDs start.
    error UnsupportedL1ChainId(uint256 l1ChainId);
    /// @notice The callback target address is zero.
    error ZeroTarget();
    /// @notice The hub already has a domain with this chain id.
    error DomainAlreadyRegistered();
    /// @notice The quorum is zero.
    error ZeroQuorum();
    /// @notice The quorum exceeds the number of validators.
    error QuorumExceedsValidators();
    /// @notice The quorum must exceed half the number of validators.
    error QuorumNotMajority();
    /// @notice The fee recipient address is zero.
    error ZeroFeeRecipient();
    /// @notice The checkpoint interval is zero.
    error ZeroCheckpointInterval();
    /// @notice The maximum number of unattested periods must be between 1 and `limit`.
    error InvalidMaxUnattestedPeriods(uint8 limit);
    /// @notice The public key does not have its suite's length, or is an all-zero X25519 key.
    error InvalidEncryptionPubKey();
    /// @notice The hub takes no keys for this HPKE suite.
    error UnsupportedEncryptionSuite(uint16 kem, uint16 kdf, uint16 aead);
    /// @notice A new encryption key must carry `expected`, the next id of the domain's keys.
    error InvalidEncryptionKeyId(uint32 expected);
    /// @notice A ciphertext sealed to `domainChainId` names `keyId`, which is none of its keys
    /// (zero if the ciphertext is shorter than a key id).
    error UnknownEncryptionKey(uint64 domainChainId, uint32 keyId);
    /// @notice The validator set contains the zero address.
    error ZeroValidator();
    /// @notice The validator set lists `validator` twice.
    error DuplicateValidator(address validator);
    /// @notice `domainChainId` is not a registered domain.
    error DomainNotRegistered(uint64 domainChainId);
    /// @notice The submitted block must follow `latestBlockNumber`, the last attested height.
    error StaleBlockNumber(uint64 latestBlockNumber);
    /// @notice The submitted block must precede `currentBlockNumber`, the current L1 block.
    error BlockNumberNotInPast(uint256 currentBlockNumber);
    /// @notice The submitted block number must be a multiple of `checkpointInterval`.
    error BlockNumberOffSchedule(uint64 checkpointInterval);
    /// @notice `signer`, recovered from the signature, is not one of the domain's validators.
    error NotValidator(address signer);
    /// @notice `signer` has already signed this transition.
    error AlreadyVoted(address signer);
    /// @notice The allowlist update must carry `expected`, the domain's next allowlist nonce.
    error AllowlistNonceMismatch(uint256 expected);
    /// @notice Fewer signatures than `quorum`, the domain's quorum, were given.
    error QuorumNotReached(uint256 quorum);
    /// @notice The signatures are not ordered by strictly ascending signer address.
    error SignersNotAscending();
    /// @notice The message's source and destination chains are the same.
    error SameDomain();
    /// @notice A message to another domain has a nonzero `from`: its sender travels inside the
    /// ciphertext.
    error EncryptedMessageWithSender();
    /// @notice A message to another domain has a nonzero `to`: its target travels inside the
    /// ciphertext.
    error EncryptedMessageWithTarget();
    /// @notice A message to another domain has a nonzero salt: its ciphertext already hides the
    /// content.
    error EncryptedMessageWithSalt();
    /// @notice The message has already been relayed.
    error MessageAlreadyRelayed();
    /// @notice The source domain's validators never attested this anchor.
    error UnknownAnchor();
    /// @notice The proof does not place the message under the anchor.
    error InvalidProof();
    /// @notice A message to the L1 was relayed with value attached.
    error UnexpectedL1CallbackFee();
    /// @notice The message is bound for another domain and must be retried on its spoke, not on
    /// the hub.
    error RetryOnDestinationDomain();
    /// @notice The message is not marked as failed, so it cannot be retried.
    error NotFailedMessage();
    /// @notice The retried callback reverted; the message stays retryable. Passed as the `details`
    /// of ERC-7751's `WrappedError`.
    error RetryFailed();
    /// @notice ERC-7751's wrapper for a failed call: calling `selector` on `target` reverted with
    /// `reason`, and `details` holds this contract's own error.
    error WrappedError(address target, bytes4 selector, bytes reason, bytes details);
    /// @notice The input would take the domain's L1-block gas sold to `gasSold`, above `limit`
    /// (`DOMAIN_BLOCK_GAS_LIMIT`).
    error DomainBlockGasLimitExceeded(uint256 gasSold, uint256 limit);
    /// @notice The input would take the domain's L1-block queue usage to `words` words, above
    /// `limit` (`DOMAIN_BLOCK_WORD_LIMIT`).
    error DomainBlockSizeLimitExceeded(uint256 words, uint256 limit);
    /// @notice `recipient` did not accept the withdrawn `amount` of fees.
    error FeeTransferFailed(address recipient, uint256 amount);
    /// @notice Delivery requires at least `minFee` for this payload.
    error DeliveryFeeTooLow(uint256 minFee);
    /// @notice Sequencing requires at least `minFee` for this payload.
    error SequencingFeeTooLow(uint256 minFee);
    /// @notice The domain's input queue has `wordsAvailable` free words left, below the
    /// `wordsNeeded` words the next queue entry requires (2 for a block entry, or 1 plus payload
    /// chunks for an input).
    error InputQueueFull(uint256 wordsNeeded, uint256 wordsAvailable);
    /// @notice The requested range extends past the queue's `capacity` words.
    error InputQueueBadIndex(uint256 capacity);
    /// @notice Opening `period` would span `maxUnattestedPeriods` or more periods past
    /// `firstPeriod`, the oldest unattested one: the domain takes no inputs until its validators
    /// attest.
    error TooManyUnattestedPeriods(uint64 period, uint64 firstPeriod, uint8 maxUnattestedPeriods);

    // --- Registration ---

    /// @notice Price of one unit of domain gas in wei. The value attached to a sequencing or
    /// message call is a non-refundable fee held for the domain's fee recipient; it buys
    /// `value / DOMAIN_GAS_PRICE` gas of domain execution. The execution client mirrors it.
    function DOMAIN_GAS_PRICE() external view returns (uint256);

    /// @notice Smallest fee a message with `dataLength` payload bytes is recorded with: enough
    /// gas for the spoke to deliver it or to mark it failed and retryable. A send or a
    /// domain-bound relay attaching less MUST revert.
    function minDeliveryFee(uint256 dataLength) external pure returns (uint256);

    /// @notice Fees the hub holds for the domain's fee recipient: every fee paid for the domain
    /// since the last withdrawal.
    function accruedFees(uint64 domainChainId) external view returns (uint256);

    /// @notice Pays the domain's `accruedFees` to its fee recipient. Anyone may call it. MUST
    /// revert, leaving the fees in the hub, if the recipient does not accept the payment.
    function withdrawFees(uint64 domainChainId) external;

    /// @notice Most gas a domain's sequenced transactions and deliveries may buy per L1 block
    /// in total; a call that would sell more MUST revert, so the work a domain block carries
    /// is bounded whatever its senders pay.
    function DOMAIN_BLOCK_GAS_LIMIT() external view returns (uint256);

    /// @notice Most input queue words a domain's inputs may take per L1 block, an input taking
    /// one word plus one per 31 payload bytes; a call that would exceed it MUST revert.
    function DOMAIN_BLOCK_WORD_LIMIT() external view returns (uint256);

    /// @notice Predicts the ID for a registration by `creator` with `salt` on this hub.
    function deriveChainId(address creator, bytes32 salt) external view returns (uint64);

    /// @notice Registers and returns the chain ID derived from the caller and `salt`, with the quorum of
    /// validator signatures required to advance the state, the recipient of sequencing fees,
    /// the domain's first encryption key (id 1), the checkpoint interval attested block numbers
    /// must be multiples of, and how many checkpoint periods may be unattested before the
    /// domain stops accepting inputs. MUST reject the L1 chain id, an already registered chain
    /// id, a zero quorum, a quorum exceeding the validator count or not above half of it (any
    /// two quorums MUST share a validator), zero or duplicate validators, a zero fee recipient,
    /// a zero interval, a period limit outside 1 to 50, and an encryption key whose id is not 1,
    /// whose suite the hub takes no keys for, whose public key does not have the suite's length
    /// or which is an all-zero X25519 key.
    function registerDomain(
        bytes32 salt,
        address[] calldata validators,
        uint256 quorum,
        address feeRecipient,
        MessageLib.EncryptionKey calldata encryptionKey,
        uint64 checkpointInterval,
        uint8 maxUnattestedPeriods
    ) external returns (uint64 domainChainId);

    function isDomainRegistered(uint64 domainChainId) external view returns (bool);
    function getValidators(uint64 domainChainId) external view returns (address[] memory);
    function quorums(uint64 domainChainId) external view returns (uint256);
    function feeRecipients(uint64 domainChainId) external view returns (address);
    function checkpointIntervals(uint64 domainChainId) external view returns (uint64);
    function maxUnattestedPeriods(uint64 domainChainId) external view returns (uint8);
    /// @notice Length of a public key of the HPKE suite (`kem`, `kdf`, `aead`), or zero if the
    /// hub takes no keys for that suite.
    function encryptionPubKeyLength(uint16 kem, uint16 kdf, uint16 aead) external pure returns (uint256);
    /// @notice The domain's latest encryption key, the one senders encrypt to; all zero for an
    /// unregistered domain.
    function latestEncryptionKeys(uint64 domainChainId) external view returns (MessageLib.EncryptionKey memory);
    /// @notice The domain's encryption key `keyId`; all zero if it has none by that id. The
    /// hub accepts ciphertexts sealed to any of a domain's keys.
    function encryptionKeys(uint64 domainChainId, uint32 keyId)
        external
        view
        returns (MessageLib.EncryptionKey memory);

    // --- State attestation ---

    /// @notice The EIP-712 digest a domain validator signs to approve a state transition, bound
    /// to this hub, the L1 chain, the domain, and the current `stateNonces` entry. Signing it
    /// attests that `newBlockHash` is the hash of the domain's last block at or before L1 block
    /// `domainBlockNumber`, and
    /// that `domainAnchor` is the merkle root of the spoke's message IDs with nonce in
    /// `[count(P), count(domainBlockNumber))`, where `P` is the previously attested block and
    /// `count(x)` the spoke's `domainMessageCount` at block `x`; zero if that range is empty.
    function stateTransitionDigest(
        uint64 domainChainId,
        uint64 domainBlockNumber,
        bytes32 newBlockHash,
        bytes32 domainAnchor
    ) external view returns (bytes32);

    /// @notice A validator submits its signature over a proposed state transition. Votes
    /// accumulate on-chain; the state advances (new root written, nonzero `domainAnchor`
    /// recorded) once a distinct quorum of the domain's registered validators has signed the
    /// same transition. `domainBlockNumber` must be above the last attested one, below the
    /// current L1 block, and a multiple of the domain's checkpoint interval. Submission is
    /// permissionless - the recovered signer is the authority.
    function submitStateSignature(
        uint64 domainChainId,
        uint64 domainBlockNumber,
        bytes32 newBlockHash,
        bytes32 domainAnchor,
        bytes calldata signature
    ) external;

    /// @notice The latest attested block hash of the domain: of its last block at or before
    /// `domainBlockNumbers`. Zero until the first attestation.
    function blockHashes(uint64 domainChainId) external view returns (bytes32);

    /// @notice The L1 block number of the latest attested block hash, not the input queue's
    /// domain block number; transitions must attest strictly increasing block numbers. Starts
    /// at the last multiple of the checkpoint interval below the registering L1 block.
    function domainBlockNumbers(uint64 domainChainId) external view returns (uint64);

    /// @notice Number of transitions the domain has advanced through. Bound into every digest,
    /// so signatures for one transition cannot be replayed against a later one.
    function stateNonces(uint64 domainChainId) external view returns (uint256);

    /// @notice Votes accumulated for a proposal, keyed by its `stateTransitionDigest`.
    function stateVotes(bytes32 digest) external view returns (uint256);

    function hasVotedFor(bytes32 digest, address validator) external view returns (bool);

    /// @notice True if `anchor` was attested as the root of a batch of messages sent from
    /// `domainChainId` (both L1 callbacks and messages to other domains).
    function domainAnchors(uint64 domainChainId, bytes32 anchor) external view returns (bool);

    // --- Delivery of domain messages ---

    /// @notice Relays a message a domain's spoke recorded, given a `proof` of its ID under an
    /// attested `anchor`. Anyone may call it, in any order, once per message.
    /// To the L1: calls `message.to.onDomainMessage` and returns whether it succeeded; a failure
    /// can be retried with `retryDomainMessage`. No value may be attached.
    /// To another domain: queues the ciphertext for that domain and returns true. `msg.value` is
    /// the delivery fee, at least `minDeliveryFee` for the ciphertext. MUST reject a ciphertext
    /// that does not start with the id of one of the destination's keys.
    function relayDomainMessage(MessageLib.DomainMessage calldata message, bytes32 anchor, bytes32[] calldata proof)
        external
        payable
        returns (bool success);

    /// @notice Permissionlessly retries an authenticated failed L1 callback with the caller's
    /// gas. A failed retry reverts with `WrappedError` (carrying `RetryFailed` as `details`),
    /// preserving the failed mark. Forwarded messages retry on their destination spoke using
    /// `retryL1Message` with the shared delivery envelope.
    function retryDomainMessage(MessageLib.DomainMessage calldata message) external;

    /// @notice True once an authenticated message has been attempted on L1 or queued to a domain.
    function relayedDomainMessages(uint64 sourceChainId, bytes32 messageHash) external view returns (bool);

    /// @notice True if an authenticated message is awaiting a successful retry.
    function failedDomainMessages(uint64 sourceChainId, bytes32 messageHash) external view returns (bool);

    // --- Domain transactions: sequenced on the L1 ---

    /// @notice Sequences a domain transaction through the L1. Holds `msg.value` for the
    /// domain's fee recipient as a prepaid, non-refundable execution fee and emits `rlpTx` (a
    /// signed domain transaction, HPKE-encrypted to one of the domain's encryption keys) for
    /// the domain clients to execute. The fee bounds the transaction's gas limit; it must be at
    /// least `minSequencingFee(rlpTx.length)`. `rlpTx` MUST start with the id of one of the
    /// domain's keys (`MessageLib.keyIdOf`).
    function sequenceToDomain(uint64 domainChainId, bytes calldata rlpTx) external payable;

    /// @notice Smallest fee a sequencing call with `payloadLength` bytes of `rlpTx` is accepted
    /// with: it buys a transaction's intrinsic gas plus the calldata floor of a zero byte per
    /// payload byte, so no input is free. A call attaching less MUST revert.
    function minSequencingFee(uint256 payloadLength) external pure returns (uint256);

    // --- Messaging: L1 -> domain ---

    /// @notice Records a message to the target domain; the domain client delivers it to the
    /// spoke as a system transaction. Nonces are per-domain and gapless (`nonce ==
    /// l1MessageCounts[domainChainId]` at recording time), so the spoke can enforce in-order,
    /// at-most-once delivery. `msg.value` is held for the domain's fee recipient and sets the
    /// delivery's gas limit (see `DOMAIN_GAS_PRICE`); it must be at least
    /// `minDeliveryFee(data.length)`.
    function sendL1Message(uint64 domainChainId, address to, bytes calldata data) external payable;

    /// @notice Sends `keyChainId`'s latest encryption key to the spoke of `domainChainId`, at
    /// `DOMAIN_SPOKE`, as an L1 message from the hub itself, carrying
    /// `MessageLib.encodeEncryptionKey(keyChainId, key)`. Anyone may call it; `msg.value` is the
    /// delivery fee, at least `minEncryptionKeyFee` of the payload and key lengths. The spoke
    /// accepts the key only from a delivery whose source is the L1 and whose sender is the hub.
    /// MUST reject an unregistered `domainChainId` or `keyChainId`.
    function sendEncryptionKey(uint64 domainChainId, uint64 keyChainId) external payable;

    /// @notice Smallest fee `sendEncryptionKey` accepts for a payload of `dataLength` bytes
    /// carrying a public key of `keyLength` bytes: the delivery fee plus the spoke's storage
    /// writes for the key.
    function minEncryptionKeyFee(uint256 dataLength, uint256 keyLength) external pure returns (uint256);

    /// @notice Number of deliveries recorded for `domainChainId`, L1 messages and forwarded
    /// encrypted domain messages alike; equals the nonce the next one will be assigned.
    function l1MessageCounts(uint64 domainChainId) external view returns (uint256);

    // --- Allowlists ---

    /// @notice The EIP-712 digest a domain validator signs to approve `update`, bound to this
    /// hub, the L1 chain and the domain.
    function allowlistUpdateDigest(uint64 domainChainId, MessageLib.AllowlistUpdate calldata update)
        external
        view
        returns (bytes32);

    /// @notice Sends `update` to the spoke of `domainChainId` as an L1 message from the hub
    /// itself carrying `MessageLib.encodeAllowlistUpdate(update)`. `signatures` are those of at
    /// least a quorum of the domain's validators over `allowlistUpdateDigest`, ordered by
    /// ascending signer address. Permissionless; `msg.value` is the delivery fee, at least
    /// `minAllowlistUpdateFee` of that payload and the accounts it adds and removes. MUST reject
    /// an unregistered domain and an update whose nonce is not `allowlistNonces(domainChainId)`.
    function updateAllowlist(
        uint64 domainChainId,
        MessageLib.AllowlistUpdate calldata update,
        bytes[] calldata signatures
    ) external payable;

    /// @notice Smallest fee an allowlist update with `dataLength` payload bytes that adds and
    /// removes `accounts` accounts in total is sent with: `minDeliveryFee` plus the gas of the
    /// spoke's storage write for each account, so the delivery can store the update whoever
    /// submits it. A call attaching less MUST revert.
    function minAllowlistUpdateFee(uint256 dataLength, uint256 accounts) external pure returns (uint256);

    /// @notice Number of allowlist updates sent to `domainChainId`; the nonce the next one must
    /// carry. Bound into every digest, so an update's signatures cannot be replayed.
    function allowlistNonces(uint64 domainChainId) external view returns (uint256);

    // --- Input queue ---
    //
    // Every sequenced transaction and recorded message is also appended, in L1 order, to the
    // destination domain's input queue: a circular buffer in the hub's storage holding the
    // inputs the domain's attested state does not cover yet.

    /// @notice Pays ahead for the state growth of queue words `[from, from + count)` that no
    /// input has reached yet, so recording into them costs what it does on a lapped queue.
    function primeInputQueue(uint64 domainChainId, uint256 from, uint256 count) external;

    /// @notice The domain's latest block and the L1 block it is derived from. The registering
    /// L1 block is block 0; every later L1 block that records an input is the next block.
    function latestDomainBlock(uint64 domainChainId)
        external
        view
        returns (uint64 l1BlockNumber, uint64 domainBlockNumber);

    /// @notice Gas the domain has sold in L1 block `blockNumber`, the one its latest block is
    /// derived from.
    function blockGas(uint64 domainChainId) external view returns (uint64 blockNumber, uint192 gasSold);
}

/// @notice Domain-side spoke, at `DOMAIN_SPOKE` in each domain's genesis state. Mirror image of the hub: it
/// records domain-origin messages by nonce and receives the L1 -> domain messages the domain
/// client delivers as system transactions. It also holds the access-control configuration the
/// domain client and RPC enforce, and the latest encryption key of each other domain, which the
/// encryption precompile seals to.
interface IDomainSpoke is IDomainAccessControl, IDomainMessageReceiver {
    /// @notice Full encoded domain-origin envelope, whether addressed to L1 or another domain.
    event DomainMessageRecorded(bytes32 indexed messageId, bytes message);

    /// @notice An encryption key of another domain was stored, from a hub message.
    event EncryptionKeySet(uint64 indexed domainChainId, MessageLib.EncryptionKey key);

    /// @notice Emitted for every protocol-delivered L1 -> domain message. `success` is the
    /// outcome of the target call; a failed delivery is retryable via `retryL1Message`.
    event L1MessageRelayed(
        bytes32 indexed messageHash,
        uint64 sourceChainId,
        address indexed from,
        address indexed to,
        uint256 nonce,
        bool success
    );

    /// @notice The message's source and destination chains are the same.
    error SameDomain();
    /// @notice The delivered message is for another domain.
    error WrongDestination();
    /// @notice The delivery nonce is below `nextNonce`, the minimum the spoke accepts.
    error OutOfOrderNonce(uint256 nextNonce);
    /// @notice The message is not marked as failed, so it cannot be retried.
    error NotFailedMessage();
    /// @notice The retried delivery failed again; the message stays retryable. When the target
    /// reverts, the retry throws ERC-7751's `WrappedError` carrying this error as `details`; when
    /// the target has no code, the retry throws this error alone.
    error RetryFailed();
    /// @notice ERC-7751's wrapper for a failed call: calling `selector` on `target` reverted with
    /// `reason`, and `details` holds this contract's own error.
    error WrappedError(address target, bytes4 selector, bytes reason, bytes details);
    /// @notice Remaining gas before calling the target is below `DELIVERY_GAS_RESERVE`.
    error InsufficientDeliveryGas();
    /// @notice This spoke holds no encryption key for `domainChainId`.
    error NoEncryptionKey(uint64 domainChainId);
    /// @notice The hub's key message carries an older key than `latestKeyId`, the one the spoke
    /// holds.
    error StaleEncryptionKey(uint32 latestKeyId);
    /// @notice The encryption precompile's result is no longer than the plaintext, so it is not a
    /// ciphertext.
    error InvalidCiphertext();
    /// @notice Only the hub on the L1 may send a message to the spoke itself.
    error NotFromHub();

    // --- Deployment binding ---

    /// @notice Chain id of the domain this spoke serves.
    function DOMAIN_CHAIN_ID() external view returns (uint64);

    /// @notice L1 chain id and hub address, bound into every outbound message ID.
    function L1_CHAIN_ID() external view returns (uint64);
    function HUB() external view returns (address);

    // --- Encryption keys of other domains ---

    /// @notice The latest encryption key of `domainChainId` the hub has sent, or all zero. Set
    /// only by `onDomainMessage` on a delivery this spoke makes to itself whose source is the L1
    /// and whose sender is the hub (`sendEncryptionKey` on the hub); any other caller or origin
    /// is rejected, and so is a key older than the one held. The encryption precompile reads
    /// this mapping to seal messages to `domainChainId`.
    function encryptionKeys(uint64 domainChainId) external view returns (MessageLib.EncryptionKey memory);

    // --- Delivery of L1 messages (protocol system transactions) ---

    /// @notice Gas kept back from a delivery's target call so the spoke can still record a
    /// failed delivery for retry after the target exhausts everything it was given.
    function DELIVERY_GAS_RESERVE() external view returns (uint256);

    /// @notice Delivers one message the hub recorded for this domain. Callable ONLY from the
    /// protocol's system transactions, which the client derives with the gas limit the recorded
    /// fee bought: from `L1MessageRecorded` events as recorded, and from
    /// `EncryptedMessageRecorded` events by opening the ciphertext into `(from, to, data)`.
    /// `message` is the delivery envelope `retryL1Message` takes too, with this domain as its
    /// destination and the nonce the hub assigned. Nonces must arrive strictly increasing; a gap
    /// is a message the client never delivers (a ciphertext it cannot open or an unpaid
    /// delivery), consumed for good by the delivery that jumps it. The client must take
    /// sourceChainId and from from the hub event or the opened plaintext, never from a caller. The
    /// spoke calls to.onDomainMessage(sourceChainId, from, data) with all gas but
    /// `DELIVERY_GAS_RESERVE`, copying no return data; a failing target, or one without code, is
    /// marked failed instead of reverting.
    function relayL1Message(MessageLib.Message calldata message) external;

    /// @notice Permissionlessly re-executes a failed delivery with the caller's gas. A failed retry
    /// reverts with `WrappedError` (carrying `RetryFailed` as `details`), or with `RetryFailed`
    /// alone when the target has no code, leaving the delivery retryable.
    function retryL1Message(MessageLib.Message calldata message) external;

    /// @notice Minimum nonce the next delivered L1 -> domain message may carry.
    function nextL1Nonce() external view returns (uint256);

    /// @notice True if the message hash was delivered but its target call failed.
    function failedL1Messages(bytes32 messageHash) external view returns (bool);

    // --- Messaging: domain -> L1 or another domain ---

    /// @notice Sends a message from `msg.sender` to `to` on the L1 or another domain and records
    /// it under the next source nonce.
    /// To the L1: the envelope names `msg.sender`, `to` and `data` in the clear, with a salt from
    /// the encryption precompile so that its ID does not confirm a guess of them.
    /// To another domain: the envelope carries only the ciphertext of
    /// `encodePlaintext(msg.sender, to, data)`, sealed by the precompile to the destination's
    /// latest encryption key the spoke holds; its `from`, `to` and `salt` are zero.
    /// MUST revert for this domain, a zero `to`, or a domain whose encryption key the spoke
    /// does not hold.
    /// @return messageId Hash of the envelope. A simulation cannot predict it, since the
    /// precompile's randomness differs there; read it from `DomainMessageRecorded`.
    function sendDomainMessage(uint64 destinationChainId, address to, bytes calldata data)
        external
        returns (bytes32 messageId);

    /// @notice Number of domain-origin messages recorded; the nonce the next one gets.
    function domainMessageCount() external view returns (uint256);

    /// @notice Recorded message ID by source nonce. Never cleared, so an attested batch can
    /// always be rebuilt from state.
    function domainMessageIds(uint256 sourceNonce) external view returns (bytes32);
}
