// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.24;

import {IDomainSpoke} from "./interfaces/IDomain.sol";
import {IDomainMessageReceiver} from "./interfaces/IDomainMessageReceiver.sol";
import {IDomainAccessPolicy} from "./interfaces/IDomainAccessControl.sol";
import {IDomainEncryption, DOMAIN_ENCRYPTION_PRECOMPILE} from "./interfaces/IDomainEncryption.sol";
import {MessageLib} from "./libraries/MessageLib.sol";

contract DomainSpoke is IDomainSpoke {
    error NotPolicyOwner();
    error NotSystemRelayer();
    error ZeroHub();
    error DomainIsL1();
    error L1ChainIdTooLarge();
    error ZeroPolicyOwner();
    error PolicyOwnerMismatch();
    error AlreadyRegistered();
    error DeploymentFailed();
    error PolicyHasNoCode();
    error InvalidSelfPolicy();
    error UnregisteredPolicy();
    error InvalidSource();
    error OutOfOrderNonce();
    error NotFailedMessage();
    error RetryFailed();
    error NotDelivery();
    error NotFromHub();
    error NoEncryptionPubKey();
    error InvalidCiphertext();
    error SameDomain();
    error ZeroTarget();
    error ZeroSalt();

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

    // Storage layout: the domain RPC reads `policyOwners` (slot 2) and `logReaders` (slot 6)
    // and the encryption precompile reads `encryptionPubKeys` (slot 7) directly from state, so
    // these declarations must not be reordered.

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
    /// @notice Encryption public key of each other domain, as the hub last sent it.
    mapping(uint64 domainChainId => bytes32 encryptionPubKey) public encryptionPubKeys;
    /// @notice Contracts that opted in via `registerPolicy` to serve as access policies for other
    /// contracts. Kept after slot 7 so the RPC and precompile storage slots stay fixed.
    mapping(address policy => bool registered) public registeredPolicies;

    modifier onlyPolicyOwner(address target) {
        address policyOwner = policyOwners[target];
        if (policyOwner == address(0) || msg.sender != policyOwner) revert NotPolicyOwner();
        _;
    }

    modifier onlySystem() {
        if (msg.sender != SYSTEM_RELAYER) revert NotSystemRelayer();
        _;
    }

    constructor(uint64 domainChainId, uint256 l1ChainId, address hub) {
        if (hub == address(0)) revert ZeroHub();
        if (domainChainId == l1ChainId) revert DomainIsL1();
        if (l1ChainId > type(uint64).max) revert L1ChainIdTooLarge();
        DOMAIN_CHAIN_ID = domainChainId;
        L1_CHAIN_ID = uint64(l1ChainId);
        HUB = hub;
    }

    // ---------------------------------------------------------------------
    // Contract deployment and access control
    // ---------------------------------------------------------------------

    function deployContract(bytes calldata initCode, address policyOwner) external returns (address deployed) {
        if (policyOwner == address(0)) revert ZeroPolicyOwner();
        bytes memory code = initCode;
        assembly ("memory-safe") {
            deployed := create(0, add(code, 32), mload(code))
        }
        if (deployed == address(0) || deployed.code.length == 0) revert DeploymentFailed();
        if (registeredPolicies[deployed]) revert AlreadyRegistered();
        address registeredOwner = policyOwners[deployed];
        if (registeredOwner != address(0) && registeredOwner != policyOwner) revert PolicyOwnerMismatch();
        if (registeredOwner == address(0)) policyOwners[deployed] = policyOwner;
        emit ContractDeployed(deployed, msg.sender, policyOwner);
    }

    function selfRegisterPolicy(address policyOwner, address initialPolicy) external {
        if (policyOwner == address(0)) revert ZeroPolicyOwner();
        if (policyOwners[msg.sender] != address(0) || registeredPolicies[msg.sender]) revert AlreadyRegistered();
        policyOwners[msg.sender] = policyOwner;
        emit ContractRegistered(msg.sender, policyOwner);
        _setAccessPolicy(msg.sender, initialPolicy);
    }

    function registerPolicy() external {
        if (msg.sender == address(this)) revert InvalidSelfPolicy();
        if (policyOwners[msg.sender] != address(0) || registeredPolicies[msg.sender]) revert AlreadyRegistered();
        registeredPolicies[msg.sender] = true;
        emit PolicyRegistered(msg.sender);
    }

    function setAccessPolicy(address target, address policy) external onlyPolicyOwner(target) {
        _setAccessPolicy(target, policy);
    }

    /// @dev Validate and store the policy, then emit `AccessPolicySet`. Authorization is enforced
    /// by the calling function. A nonzero policy must have code, must not be this spoke, and when
    /// distinct from `target` must have opted in via `registerPolicy`.
    /// @param target Address whose call access is governed by the policy.
    /// @param policy Policy to install, or zero to admit every caller.
    function _setAccessPolicy(address target, address policy) internal {
        if (policy != address(0) && policy.code.length == 0) revert PolicyHasNoCode();
        if (policy == address(this)) revert InvalidSelfPolicy();
        if (policy != address(0) && policy != target && !registeredPolicies[policy]) {
            revert UnregisteredPolicy();
        }
        accessPolicies[target] = policy;
        emit AccessPolicySet(target, policy);
    }

    function setLogReader(address target, address reader, bool allowed) external onlyPolicyOwner(target) {
        logReaders[target][reader] = allowed;
        emit LogReaderSet(target, reader, allowed);
    }

    /// @notice Ask the policy named for `context`; no policy means allow.
    /// @dev Anything but a canonical ABI `true` denies, so a policy that reverts, runs out of
    /// gas or returns something else fails closed. Only one word of the answer is copied back.
    function canCall(address caller, address context, bytes calldata data) external view returns (bool) {
        address policy = accessPolicies[context];
        if (policy == address(0)) return true;
        bytes memory query = abi.encodeCall(IDomainAccessPolicy.canCall, (caller, context, data));
        bool ok;
        uint256 verdict;
        assembly ("memory-safe") {
            ok := staticcall(gas(), policy, add(query, 32), mload(query), 0, 32)
            ok := and(ok, eq(returndatasize(), 32))
            verdict := mload(0)
        }
        return ok && verdict == 1;
    }

    // ---------------------------------------------------------------------
    // Delivery of L1 messages (protocol system transactions)
    // ---------------------------------------------------------------------

    function relayL1Message(uint64 sourceChainId, address from, address to, bytes calldata data, uint256 nonce)
        external
        onlySystem
    {
        if (sourceChainId == DOMAIN_CHAIN_ID) revert InvalidSource();
        if (nonce < nextL1Nonce) revert OutOfOrderNonce();
        nextL1Nonce = nonce + 1;
        MessageLib.Message memory message = MessageLib.Message(sourceChainId, from, to, data, nonce);
        bytes32 messageHash = MessageLib.hashMessage(message);
        bool success = to.code.length != 0 && _callReceiver(message, DELIVERY_GAS_RESERVE);
        if (!success) failedL1Messages[messageHash] = true;
        emit L1MessageRelayed(messageHash, sourceChainId, from, to, nonce, success);
    }

    function retryL1Message(MessageLib.Message calldata message) external {
        bytes32 messageHash = MessageLib.hashMessage(message);
        if (!failedL1Messages[messageHash]) revert NotFailedMessage();
        delete failedL1Messages[messageHash];
        if (message.to.code.length == 0 || !_callReceiver(message, 0)) revert RetryFailed();
        emit L1MessageRelayed(messageHash, message.sourceChainId, message.from, message.to, message.nonce, true);
    }

    /// @dev Calls the target with every unit of gas but `gasReserve`, measured once the call
    /// data is built, and copies no return data, so nothing the target does can eat the reserve.
    function _callReceiver(MessageLib.Message memory message, uint256 gasReserve) internal returns (bool success) {
        bytes memory input =
            abi.encodeCall(IDomainMessageReceiver.onDomainMessage, (message.sourceChainId, message.from, message.data));
        address target = message.to;
        assembly ("memory-safe") {
            let budget := gas()
            if lt(budget, gasReserve) { revert(0, 0) }
            success := call(sub(budget, gasReserve), target, 0, add(input, 32), mload(input), 0, 0)
        }
    }

    // ---------------------------------------------------------------------
    // Hub messages to this spoke
    // ---------------------------------------------------------------------

    /// @notice Stores an encryption public key the hub sent. Reached only through this spoke's own
    /// delivery of a message whose source is the L1 and whose sender is the hub.
    function onDomainMessage(uint64 sourceChainId, address from, bytes calldata data) external {
        if (msg.sender != address(this)) revert NotDelivery();
        if (sourceChainId != L1_CHAIN_ID || from != HUB) revert NotFromHub();
        (uint64 domainChainId, bytes32 encryptionPubKey) = MessageLib.decodeEncryptionPubKey(data);
        encryptionPubKeys[domainChainId] = encryptionPubKey;
        emit EncryptionPubKeySet(domainChainId, encryptionPubKey);
    }

    // ---------------------------------------------------------------------
    // Domain-origin messaging (L1 execution or forwarding to another domain)
    // ---------------------------------------------------------------------

    function sendDomainMessage(uint64 destinationChainId, address to, bytes calldata data, bytes32 salt)
        external
        returns (bytes32 messageId)
    {
        if (destinationChainId == DOMAIN_CHAIN_ID) revert SameDomain();
        if (to == address(0)) revert ZeroTarget();
        if (destinationChainId == L1_CHAIN_ID) {
            if (salt == bytes32(0)) revert ZeroSalt();
            return _recordDomainMessage(destinationChainId, msg.sender, to, data, salt);
        }
        if (encryptionPubKeys[destinationChainId] == bytes32(0)) revert NoEncryptionPubKey();
        // The sender travels inside the sealed plaintext, so the envelope names nobody. The
        // ciphertext already hides the content, so the envelope carries no salt and `salt` is unused.
        bytes memory plaintext = MessageLib.encodePlaintext(msg.sender, to, data);
        bytes memory ciphertext = IDomainEncryption(DOMAIN_ENCRYPTION_PRECOMPILE)
            .sealMessage(destinationChainId, domainMessageCount, plaintext);
        // A ciphertext is longer than what it seals: an empty or echoed result is not one.
        if (ciphertext.length <= plaintext.length) revert InvalidCiphertext();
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
