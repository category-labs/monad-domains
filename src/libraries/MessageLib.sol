// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.24;

/// @notice Canonical encoding of cross-domain messages and of the token bridge payload
/// carried inside them, shared by the hub, the spoke and both bridges.
library MessageLib {
    /// @notice An authenticated domain-origin message. The source spoke assigns origin and nonce.
    /// The hub proves this envelope and assigns a separate destination delivery nonce when forwarding.
    /// The destination selects L1 execution or domain forwarding, and with it the envelope's shape.
    /// Bound for the L1, `from`, `to` and `data` are the sender, target and payload of the callback.
    /// Bound for another domain, `from`, `to` and `salt` are zero and `data` is
    /// `encodePlaintext(from, to, data)` sealed to one of that domain's encryption keys, whose
    /// id leads it (`keyIdOf`).
    struct DomainMessage {
        uint64 sourceChainId;
        uint64 destinationChainId;
        address from;
        address to;
        uint256 sourceNonce;
        bytes32 salt;
        bytes data;
    }

    /// @notice Leads the preimage of every domain message ID, so no other hash of the protocol
    /// and no later envelope version can equal one.
    bytes32 internal constant DOMAIN_MESSAGE_V1_TAG = keccak256("monad.domains.domain-message.v1");

    /// @notice Binds the envelope to its version and one protocol deployment as well as both
    /// domains.
    function hashDomainMessage(DomainMessage memory message, uint256 l1ChainId, address hub)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(
            abi.encode(
                DOMAIN_MESSAGE_V1_TAG,
                l1ChainId,
                hub,
                message.sourceChainId,
                message.destinationChainId,
                message.from,
                message.to,
                message.sourceNonce,
                message.salt,
                keccak256(message.data)
            )
        );
    }

    /// @notice What a domain-bound envelope seals: the authenticated sender, the target and its
    /// payload.
    function encodePlaintext(address from, address to, bytes memory data) internal pure returns (bytes memory) {
        return abi.encode(from, to, data);
    }

    /// @notice Shared delivery envelope for L1-origin and forwarded domain messages. The hub
    /// authenticates sourceChainId and assigns a nonce in destinationChainId's queue; `from` is
    /// the L1 sender the hub recorded, or the sender a forwarded ciphertext opens to.
    /// `to` is always the destination application; data is its original payload.
    struct Message {
        uint64 sourceChainId;
        uint64 destinationChainId;
        address from;
        address to;
        bytes data;
        uint256 nonce;
    }

    /// @notice Delivery hash binds the authenticated origin, the destination domain, target,
    /// payload and queue nonce.
    function hashMessage(Message memory message) internal pure returns (bytes32) {
        return hashMessage({
            sourceChainId: message.sourceChainId,
            destinationChainId: message.destinationChainId,
            from: message.from,
            to: message.to,
            data: message.data,
            nonce: message.nonce
        });
    }

    /// @notice Computes the delivery hash from the fields the hub records.
    function hashMessage(
        uint64 sourceChainId,
        uint64 destinationChainId,
        address from,
        address to,
        bytes memory data,
        uint256 nonce
    ) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(sourceChainId, destinationChainId, from, to, keccak256(data), nonce));
    }

    /// @notice Encodes the token bridge payload placed in `Message.data`. The recipient
    /// lives here (not in `Message.to`) so the receiving bridge can authenticate both
    /// `from` and `to` as the two bridge contracts.
    function encodeTransfer(address recipient, address l1Token, uint256 amount) internal pure returns (bytes memory) {
        return abi.encode(recipient, l1Token, amount);
    }

    /// @notice First word of the hub's allowlist update message to a spoke. Above every chain id,
    /// so the payload cannot be read as an encryption key message, which starts with one.
    uint256 internal constant ALLOWLIST_UPDATE_TAG = 1 << 64;

    /// @notice The allowlists a domain's validators maintain on its spoke: the accounts whose
    /// transactions the domain executes, and the accounts whose transactions may create
    /// contracts.
    enum Allowlist {
        Senders,
        Deployers
    }

    /// @notice One change to an allowlist: what the domain's validators sign and the hub sends
    /// to the spoke.
    struct AllowlistUpdate {
        /// @dev Position in the domain's sequence of updates.
        uint256 nonce;
        Allowlist list;
        /// @dev Whether the list is enforced from this update on; a list that is not admits
        /// every account.
        bool enforced;
        address[] added;
        /// @dev Applied after `added`: an account in both arrays ends up off the list.
        address[] removed;
    }

    /// @notice An encryption public key of a domain, with the HPKE suite (RFC 9180) it is used
    /// with. A key keeps its suite for good, so its id alone tells a ciphertext's reader both.
    struct EncryptionKey {
        /// @dev Position in the domain's sequence of keys, from 1; assigned by the hub.
        uint32 id;
        /// @dev HPKE KEM, KDF and AEAD identifiers, from the RFC 9180 registries.
        uint16 kem;
        uint16 kdf;
        uint16 aead;
        /// @dev The public key, serialized as its KEM specifies (`SerializePublicKey`).
        bytes publicKey;
    }

    /// @notice Bytes of the key id that leads every ciphertext sealed to a domain.
    uint256 internal constant KEY_ID_LENGTH = 4;

    /// @notice Id of the key `ciphertext` names: its first four bytes, or zero, which no key
    /// has, if it is shorter.
    function keyIdOf(bytes memory ciphertext) internal pure returns (uint32 keyId) {
        if (ciphertext.length < KEY_ID_LENGTH) return 0;
        assembly ("memory-safe") {
            keyId := shr(224, mload(add(ciphertext, 32)))
        }
    }

    /// @notice Encodes the payload of the hub's encryption key message to a spoke: the domain a
    /// key belongs to and the key.
    function encodeEncryptionKey(uint64 domainChainId, EncryptionKey memory key)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encode(domainChainId, key);
    }

    /// @notice Decodes a payload produced by `encodeEncryptionKey`.
    function decodeEncryptionKey(bytes calldata data)
        internal
        pure
        returns (uint64 domainChainId, EncryptionKey memory key)
    {
        (domainChainId, key) = abi.decode(data, (uint64, EncryptionKey));
    }

    /// @notice Encodes the payload of the hub's allowlist update message to a spoke.
    function encodeAllowlistUpdate(AllowlistUpdate memory update) internal pure returns (bytes memory) {
        return abi.encode(ALLOWLIST_UPDATE_TAG, update);
    }

    /// @notice Whether a payload the hub sent to a spoke is an allowlist update.
    function isAllowlistUpdate(bytes calldata data) internal pure returns (bool) {
        return data.length >= 32 && uint256(bytes32(data)) == ALLOWLIST_UPDATE_TAG;
    }

    /// @notice Decodes a payload `isAllowlistUpdate` accepted; the tag is not checked again here.
    function decodeAllowlistUpdate(bytes calldata data) internal pure returns (AllowlistUpdate memory update) {
        (, update) = abi.decode(data, (uint256, AllowlistUpdate));
    }

    /// @notice Decodes a token bridge payload produced by `encodeTransfer`.
    function decodeTransfer(bytes calldata data)
        internal
        pure
        returns (address recipient, address l1Token, uint256 amount)
    {
        (recipient, l1Token, amount) = abi.decode(data, (address, address, uint256));
    }
}
