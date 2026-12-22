// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.24;

// Address of the execution client's encryption precompile on every domain.
address constant DOMAIN_ENCRYPTION_PRECOMPILE = 0x0000000000000000000000000000000000001a7e;

/// @notice Encryption precompile of the domain's execution client, absent on the L1. Only the
/// spoke may call it, with a plain CALL without value; any other call reverts. Its randomness is
/// derived from the domain's secret seed: every node computes the same value and nobody without
/// the seed can predict it.
interface IDomainEncryption {
    /// @notice Encrypts `plaintext` to the encryption config the spoke holds for
    /// `destinationChainId`, bound to this domain, the destination, `sequenceNumber` and the
    /// config's key ID so that it opens only as that message. The ciphertext leads with the key
    /// ID as four big-endian bytes. Reverts if the spoke holds no config for the destination, or
    /// one whose scheme the client does not implement.
    function sealMessage(uint64 destinationChainId, uint256 sequenceNumber, bytes calldata plaintext)
        external
        returns (bytes memory ciphertext);

    /// @notice Returns a fresh salt for a message to the L1, so that the message's ID does not
    /// confirm a guess of its contents.
    function salt() external returns (bytes32);
}
