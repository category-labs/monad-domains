// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.24;

// Address of the execution client's encryption precompile on every domain.
address constant DOMAIN_ENCRYPTION_PRECOMPILE = 0x0000000000000000000000000000000000001a7e;

/// @notice Encryption precompile of the domain's execution client, at
/// `DOMAIN_ENCRYPTION_PRECOMPILE` on every domain and absent on the L1.
/// Every node executing the domain must get the same results, so the precompile derives its
/// randomness from the domain's secret seed instead of drawing it at random; without the seed,
/// nobody can predict it. To give each call different randomness, the client counts the calls
/// made in each transaction. A call that reverts still counts. A call that halts with an error,
/// such as running out of gas, is taken off the count again, but it returns nothing, so its
/// randomness is never seen. Each call's randomness is derived from the seed, the transaction's
/// sender and nonce, and the count at that call. Simulations, such as `eth_call`, also mix in a
/// fresh random value, so they never reproduce a real transaction's randomness.
interface IDomainEncryption {
    // --- Spoke only: these revert for any other caller ---

    /// @notice Spoke only. Encrypts `plaintext` so that only the domain `destinationChainId`
    /// can decrypt it, with the encryption public key the spoke stores for
    /// `destinationChainId`. Encrypting the same plaintext twice gives different ciphertexts.
    /// The ciphertext is bound to this domain, `destinationChainId` and `sequenceNumber`:
    /// decrypting it with any other values fails, so it cannot be passed off as another message.
    /// @dev Reverts for any caller but the spoke, for a domain whose key the spoke does not
    /// hold, for any call that is not a plain CALL without value, and on any other failure.
    function sealMessage(uint64 destinationChainId, uint256 sequenceNumber, bytes calldata plaintext)
        external
        returns (bytes memory ciphertext);

    /// @notice Spoke only. Returns a new, unpredictable salt on every call. The spoke puts one
    /// in each message to the L1: the message's ID is a hash of the message, and the salt keeps
    /// anyone from confirming a guess of the message's contents by hashing the guess. It takes
    /// no arguments: the salt comes from the precompile's randomness, not from the message.
    /// @dev Reverts for any caller but the spoke and for any call that is not a plain CALL
    /// without value.
    function salt() external returns (bytes32);

    // --- Any contract ---

    /// @notice Encrypts `blob` with the encryption public key the spoke stores for
    /// `destinationChainId`, so that only contract `to` on `destinationChainId` can decrypt it,
    /// by calling `unseal` with the same `appContext`. `appContext` is whatever the application
    /// binds the blob to, such as what the blob is for. Sealing the same blob twice gives
    /// different sealed blobs.
    /// @dev Reverts for a domain whose key the spoke does not hold, for any call that is not a
    /// plain CALL without value, and on any other failure.
    function seal(bytes calldata blob, uint64 destinationChainId, address to, bytes calldata appContext)
        external
        returns (bytes memory sealedBlob);

    /// @notice Decrypts `sealedBlob` for the calling contract. It opens only on the domain the
    /// blob was sealed for, only when called by the contract named as `to`, and only with the
    /// same `appContext`.
    /// @dev Reverts with no data if the blob does not open, and for any call that is not a plain
    /// CALL without value.
    function unseal(bytes calldata sealedBlob, bytes calldata appContext) external returns (bytes memory blob);
}
