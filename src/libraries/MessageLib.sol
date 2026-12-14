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
    /// `encodePlaintext(from, to, data)` sealed to that domain's encryption public key.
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

    /// @notice Encodes the payload of the hub's encryption public key message to a spoke: the
    /// domain a key belongs to and the key.
    function encodeEncryptionPubKey(uint64 domainChainId, bytes32 encryptionPubKey)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encode(domainChainId, encryptionPubKey);
    }

    /// @notice Decodes a payload produced by `encodeEncryptionPubKey`.
    function decodeEncryptionPubKey(bytes memory data)
        internal
        pure
        returns (uint64 domainChainId, bytes32 encryptionPubKey)
    {
        (domainChainId, encryptionPubKey) = abi.decode(data, (uint64, bytes32));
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
