// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.27;

import {LowLevelCall} from "@openzeppelin/contracts/utils/LowLevelCall.sol";
import {IDomainSpoke} from "./interfaces/IDomain.sol";
import {IDomainMessageReceiver} from "./interfaces/IDomainMessageReceiver.sol";
import {IDomainAccessPolicy} from "./interfaces/IDomainAccessControl.sol";
import {IDomainEncryption, DOMAIN_ENCRYPTION_PRECOMPILE} from "./interfaces/IDomainEncryption.sol";
import {MessageLib} from "./libraries/MessageLib.sol";

contract DomainSpoke is IDomainSpoke {
    /// @dev An encryption key of another domain and its id, as the encryption precompile reads
    /// them: the first word packs `aead(16) | kdf(16) | kem(16) | id(32)` from the high bits
    /// down, the second is the public key in Solidity's `bytes` layout (the length word, the
    /// data from its hash on).
    struct HeldEncryptionKey {
        uint32 id;
        uint16 kem;
        uint16 kdf;
        uint16 aead;
        bytes publicKey;
    }

    /// @notice The hub address is zero.
    error ZeroHub();
    /// @notice The domain chain id matches the L1 chain id.
    error DomainIsL1();
    /// @notice The L1 chain id does not fit in a uint64.
    error L1ChainIdTooLarge();

    /// @notice Sender of protocol-injected system transactions: the L1 system sender.
    address public constant SYSTEM_RELAYER = 0x6f49a8F621353f12378d0046E7d7e4b9B249DC9e;

    /// @notice Gas kept back from a delivery's target call so the spoke can still record a
    /// failed delivery for retry after the target exhausts everything it was given.
    uint256 public constant DELIVERY_GAS_RESERVE = 60_000;

    /// @notice Chain id of the domain this spoke serves.
    uint64 public immutable DOMAIN_CHAIN_ID;
    /// @notice L1 chain id bound into every outbound message ID.
    uint64 public immutable L1_CHAIN_ID;
    /// @notice Hub address bound into every outbound message ID.
    address public immutable HUB;

    // Storage layout: the domain RPC reads `policyOwners` (slot 2) and `logReaders` (slot 6),
    // the encryption precompile reads `_encryptionKeys` (slot 7) and the execution client
    // reads `allowlists` (slot 8) and `allowlistEnforced` (slot 9) directly from state, so these
    // declarations must not be reordered.

    /// @notice Number of domain-origin messages recorded so far; the nonce the next one gets.
    uint256 public domainMessageCount;
    /// @notice Message ID of every recorded domain-origin message, by source nonce.
    mapping(uint256 sourceNonce => bytes32 messageId) public domainMessageIds;
    /// @notice Account that may name each contract's access policy; zero until the contract
    /// is deployed through `deployContract` or calls `selfRegisterPolicy`.
    mapping(address target => address policyOwner) public policyOwners;
    /// @notice Policy deciding calls into each contract; zero admits every caller.
    mapping(address target => address policy) public accessPolicies;
    /// @notice Minimum nonce the next delivered L1 -> domain message may carry.
    uint256 public nextL1Nonce;
    /// @notice Hashes of delivered messages whose target call failed; retryable via
    /// `retryL1Message`.
    mapping(bytes32 messageHash => bool failed) public failedL1Messages;
    /// @notice Accounts besides the policy owner that the domain RPC lets read every log of a
    /// contract.
    mapping(address target => mapping(address reader => bool allowed)) public logReaders;
    /// @dev Latest encryption key of each other domain the hub has sent, with its id.
    mapping(uint64 domainChainId => HeldEncryptionKey key) internal _encryptionKeys;
    /// @notice Accounts on each allowlist, as the hub's updates left them.
    mapping(MessageLib.Allowlist list => mapping(address account => bool allowed)) public allowlists;
    /// @notice Whether each allowlist is enforced; one that is not admits every account.
    mapping(MessageLib.Allowlist list => bool enforced) public allowlistEnforced;
    /// @notice Minimum nonce the next allowlist update may carry.
    uint256 public nextAllowlistNonce;

    modifier onlyPolicyOwner(address target) {
        address policyOwner = policyOwners[target];
        require(policyOwner != address(0) && msg.sender == policyOwner, Unauthorized(msg.sender));
        _;
    }

    modifier onlySystem() {
        require(msg.sender == SYSTEM_RELAYER, Unauthorized(msg.sender));
        _;
    }

    constructor(uint64 domainChainId, uint256 l1ChainId, address hub) {
        require(hub != address(0), ZeroHub());
        require(domainChainId != l1ChainId, DomainIsL1());
        require(l1ChainId <= type(uint64).max, L1ChainIdTooLarge());
        DOMAIN_CHAIN_ID = domainChainId;
        L1_CHAIN_ID = uint64(l1ChainId);
        HUB = hub;
    }

    // ---------------------------------------------------------------------
    // Contract deployment and access control
    // ---------------------------------------------------------------------

    function deployContract(bytes calldata initCode, address policyOwner) external returns (address deployed) {
        require(policyOwner != address(0), ZeroAddress());
        bytes memory code = initCode;
        assembly ("memory-safe") {
            deployed := create(0, add(code, 32), mload(code))
        }
        // A failed creation leaves the constructor's revert data, if any, as return data; one that
        // succeeds leaves none.
        if (deployed == address(0) || deployed.code.length == 0) revert DeploymentFailed(LowLevelCall.returnData());
        address registeredOwner = policyOwners[deployed];
        require(registeredOwner == address(0) || registeredOwner == policyOwner, PolicyOwnerMismatch(registeredOwner));
        if (registeredOwner == address(0)) policyOwners[deployed] = policyOwner;
        emit ContractDeployed(deployed, msg.sender, policyOwner);
    }

    function selfRegisterPolicy(address policyOwner, address initialPolicy) external {
        require(policyOwner != address(0), ZeroAddress());
        require(policyOwners[msg.sender] == address(0), AlreadyRegistered());
        policyOwners[msg.sender] = policyOwner;
        emit ContractRegistered(msg.sender, policyOwner);
        _setAccessPolicy(msg.sender, initialPolicy);
    }

    function setAccessPolicy(address target, address policy) external onlyPolicyOwner(target) {
        _setAccessPolicy(target, policy);
    }

    /// @dev Validate and store the policy, then emit `AccessPolicySet`. Authorization is enforced
    /// by the calling function. A nonzero policy must have code, must not be this spoke, and
    /// must be the target itself or accept it.
    /// @param target Address whose call access is governed by the policy.
    /// @param policy Policy to install, or zero to admit every caller.
    function _setAccessPolicy(address target, address policy) internal {
        require(policy == address(0) || policy.code.length != 0, PolicyHasNoCode());
        require(policy != address(this), InvalidSelfPolicy());
        if (policy != address(0) && policy != target) _requireAcceptance(policy, target);
        accessPolicies[target] = policy;
        emit AccessPolicySet(target, policy);
    }

    /// @dev Reverts unless `policy` answers `acceptPolicyTarget(target, msg.sender)` with its selector.
    function _requireAcceptance(address policy, address target) internal view {
        bytes memory query = abi.encodeCall(IDomainAccessPolicy.acceptPolicyTarget, (target, msg.sender));
        (bool ok, bytes32 answer,) = LowLevelCall.staticcallReturn64Bytes(policy, query);
        bool accepted = ok && LowLevelCall.returnDataSize() == 32
            && answer == bytes32(IDomainAccessPolicy.acceptPolicyTarget.selector);
        require(accepted, PolicyRejectedTarget(policy));
    }

    function setLogReader(address target, address reader, bool allowed) external onlyPolicyOwner(target) {
        logReaders[target][reader] = allowed;
        emit LogReaderSet(target, reader, allowed);
    }

    /// @notice Ask the policy named for `context`; no policy means allow.
    /// @dev The policy receives the original calldata, including any trailing bytes.
    /// Only a successful call returning exactly one ABI-encoded `true` allows access.
    function canCall(address, address context, bytes calldata) external view returns (bool) {
        address policy = accessPolicies[context];
        if (policy == address(0)) return true;
        // This function has the signature of IDomainAccessPolicy.canCall, so forwarding msg.data
        // skips re-encoding the arguments. If either ABI changes, recheck the selector, argument
        // layout, and return type here.
        (bool ok, bytes32 verdict,) = LowLevelCall.staticcallReturn64Bytes(policy, msg.data);
        return ok && LowLevelCall.returnDataSize() == 32 && uint256(verdict) == 1;
    }

    function isAllowed(MessageLib.Allowlist list, address account) external view returns (bool) {
        return !allowlistEnforced[list] || allowlists[list][account];
    }

    function encryptionKeys(uint64 domainChainId)
        external
        view
        returns (uint32 keyId, MessageLib.EncryptionKey memory key)
    {
        HeldEncryptionKey storage held = _encryptionKeys[domainChainId];
        return (held.id, MessageLib.EncryptionKey(held.kem, held.kdf, held.aead, held.publicKey));
    }

    // ---------------------------------------------------------------------
    // Delivery of L1 messages (protocol system transactions)
    // ---------------------------------------------------------------------

    function relayL1Message(MessageLib.Message memory message) external onlySystem {
        require(message.sourceChainId != DOMAIN_CHAIN_ID, SameDomain());
        require(message.destinationChainId == DOMAIN_CHAIN_ID, WrongDestination());
        uint256 nonce = message.nonce;
        uint256 nextNonce = nextL1Nonce;
        require(nonce >= nextNonce, OutOfOrderNonce(nextNonce));
        nextL1Nonce = nonce + 1;
        bytes32 messageHash = MessageLib.hashMessage(message);
        bool success = message.to.code.length != 0 && _callReceiver(message, DELIVERY_GAS_RESERVE);
        if (!success) failedL1Messages[messageHash] = true;
        emit L1MessageRelayed(messageHash, message.sourceChainId, message.from, message.to, nonce, success);
    }

    function retryL1Message(MessageLib.Message memory message) external {
        bytes32 messageHash = MessageLib.hashMessage(message);
        require(failedL1Messages[messageHash], NotFailedMessage());
        delete failedL1Messages[messageHash];
        // No call is made, so there is no revert to wrap.
        require(message.to.code.length != 0, RetryFailed());
        // A retry runs on the caller's gas, so copying the revert data can only cost the caller.
        if (!_callReceiver(message, 0)) {
            revert WrappedError(
                message.to,
                IDomainMessageReceiver.onDomainMessage.selector,
                LowLevelCall.returnData(),
                abi.encodeWithSelector(RetryFailed.selector)
            );
        }
        emit L1MessageRelayed(messageHash, message.sourceChainId, message.from, message.to, message.nonce, true);
    }

    /// @dev Calls the target with every unit of gas but `gasReserve`, measured once the call
    /// data is built, and copies no return data, so nothing the target does can eat the reserve.
    function _callReceiver(MessageLib.Message memory message, uint256 gasReserve) internal returns (bool success) {
        bytes memory input =
            abi.encodeCall(IDomainMessageReceiver.onDomainMessage, (message.sourceChainId, message.from, message.data));
        address target = message.to;
        bytes4 insufficientGas = InsufficientDeliveryGas.selector;
        assembly ("memory-safe") {
            let budget := gas()
            if lt(budget, gasReserve) {
                mstore(0, insufficientGas)
                revert(0, 4)
            }
            success := call(sub(budget, gasReserve), target, 0, add(input, 32), mload(input), 0, 0)
        }
    }

    // ---------------------------------------------------------------------
    // Hub messages to this spoke
    // ---------------------------------------------------------------------

    /// @notice Stores an encryption key or applies an allowlist update the hub sent. Reached
    /// only through this spoke's own delivery of a message whose source is the L1 and whose
    /// sender is the hub.
    function onDomainMessage(uint64 sourceChainId, address from, bytes calldata data) external {
        require(msg.sender == address(this), Unauthorized(msg.sender));
        require(sourceChainId == L1_CHAIN_ID && from == HUB, NotFromHub());
        if (MessageLib.isAllowlistUpdate(data)) {
            _updateAllowlist(MessageLib.decodeAllowlistUpdate(data));
        } else {
            (uint64 domainChainId, uint32 keyId, MessageLib.EncryptionKey memory key) =
                MessageLib.decodeEncryptionKey(data);
            // A failed delivery can be retried after a later key was stored, so an older key is
            // rejected instead of replacing it. The hub never gives one id two keys, so
            // storing the same key again changes nothing.
            HeldEncryptionKey storage held = _encryptionKeys[domainChainId];
            uint32 latestKeyId = held.id;
            require(keyId >= latestKeyId, StaleEncryptionKey(latestKeyId));
            held.id = keyId;
            held.kem = key.kem;
            held.kdf = key.kdf;
            held.aead = key.aead;
            held.publicKey = key.publicKey;
            emit EncryptionKeySet(domainChainId, keyId, key);
        }
    }

    /// @dev A failed delivery can be retried after later updates were applied, so an update
    /// older than the last applied one is rejected instead of undoing them.
    function _updateAllowlist(MessageLib.AllowlistUpdate memory update) internal {
        uint256 nextNonce = nextAllowlistNonce;
        require(update.nonce >= nextNonce, StaleAllowlistUpdate(nextNonce));
        nextAllowlistNonce = update.nonce + 1;
        allowlistEnforced[update.list] = update.enforced;
        mapping(address account => bool allowed) storage list = allowlists[update.list];
        for (uint256 i = 0; i < update.added.length; i++) {
            list[update.added[i]] = true;
        }
        for (uint256 i = 0; i < update.removed.length; i++) {
            list[update.removed[i]] = false;
        }
        emit AllowlistUpdated(update.list, update.nonce, update.enforced, update.added, update.removed);
    }

    // ---------------------------------------------------------------------
    // Domain-origin messaging (L1 execution or forwarding to another domain)
    // ---------------------------------------------------------------------

    function sendDomainMessage(uint64 destinationChainId, address to, bytes calldata data)
        external
        returns (bytes32 messageId)
    {
        require(destinationChainId != DOMAIN_CHAIN_ID, SameDomain());
        require(to != address(0), ZeroAddress());
        if (destinationChainId == L1_CHAIN_ID) {
            bytes32 salt = IDomainEncryption(DOMAIN_ENCRYPTION_PRECOMPILE).salt();
            return _recordDomainMessage(destinationChainId, msg.sender, to, data, salt);
        }
        require(_encryptionKeys[destinationChainId].id != 0, NoEncryptionKey(destinationChainId));
        // The sender travels inside the sealed plaintext, so the envelope names nobody. The
        // ciphertext already hides the content, so the envelope carries no salt.
        bytes memory plaintext = MessageLib.encodePlaintext(msg.sender, to, data);
        // The fixed encryption precompile returns ciphertext without calling the spoke.
        // forge-lint: disable-start(reentrancy-no-eth)
        bytes memory ciphertext = IDomainEncryption(DOMAIN_ENCRYPTION_PRECOMPILE)
            .sealMessage(destinationChainId, domainMessageCount, plaintext);
        // forge-lint: disable-end(reentrancy-no-eth)
        // A ciphertext is longer than what it seals: an empty or echoed result is not one.
        require(ciphertext.length > plaintext.length, InvalidCiphertext());
        messageId = _recordDomainMessage(destinationChainId, address(0), address(0), ciphertext, bytes32(0));
    }

    /// @dev Assigns the next source nonce, stores the message ID and emits the full envelope.
    function _recordDomainMessage(uint64 destinationChainId, address from, address to, bytes memory data, bytes32 salt)
        internal
        returns (bytes32 messageId)
    {
        uint256 sourceNonce = domainMessageCount++;
        MessageLib.DomainMessage memory message = MessageLib.DomainMessage({
            sourceChainId: DOMAIN_CHAIN_ID,
            destinationChainId: destinationChainId,
            from: from,
            to: to,
            sourceNonce: sourceNonce,
            salt: salt,
            data: data
        });
        messageId = MessageLib.hashDomainMessage(message, L1_CHAIN_ID, HUB);
        domainMessageIds[sourceNonce] = messageId;
        emit DomainMessageRecorded(messageId, abi.encode(message));
    }
}
