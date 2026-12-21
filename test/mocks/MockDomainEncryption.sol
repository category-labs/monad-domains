// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.24;

import {IDomainSpoke} from "../../src/interfaces/IDomain.sol";
import {IDomainEncryption} from "../../src/interfaces/IDomainEncryption.sol";
import {EncryptionConfig} from "../../src/libraries/EncryptionConfig.sol";

/// @dev Test double for the encryption precompile, etched at `DOMAIN_ENCRYPTION_PRECOMPILE`.
/// Takes the destination's encryption config from the calling spoke and "seals" by prefixing the
/// plaintext with the config's key ID and then the sealer, its domain, the destination, the
/// sequence number and the config, so a test can open the ciphertext with `openMessage`. Every
/// salt is the one it was deployed with.
contract MockDomainEncryption is IDomainEncryption {
    /// @dev What a mock ciphertext opens to.
    struct Sealed {
        address sealer;
        uint64 sourceChainId;
        uint64 destinationChainId;
        uint256 sequenceNumber;
        uint32 keyId;
        uint8 scheme;
        bytes publicKey;
        bytes plaintext;
    }

    bytes32 private immutable SALT;

    /// @dev Number of successful seals.
    uint256 public seals;

    constructor(bytes32 salt_) {
        SALT = salt_;
    }

    function salt() external view returns (bytes32) {
        return SALT;
    }

    function sealMessage(uint64 destinationChainId, uint256 sequenceNumber, bytes calldata plaintext)
        external
        returns (bytes memory ciphertext)
    {
        (uint32 keyId, EncryptionConfig memory config) = IDomainSpoke(msg.sender).encryptionConfigs(destinationChainId);
        require(keyId != 0, "MockDomainEncryption: unknown encryption config");
        seals++;
        return abi.encodePacked(
            keyId,
            abi.encode(
                Sealed({
                    sealer: msg.sender,
                    sourceChainId: IDomainSpoke(msg.sender).DOMAIN_CHAIN_ID(),
                    destinationChainId: destinationChainId,
                    sequenceNumber: sequenceNumber,
                    keyId: keyId,
                    scheme: uint8(config.scheme),
                    publicKey: config.publicKey,
                    plaintext: plaintext
                })
            )
        );
    }

    /// @dev Opens a ciphertext produced by `sealMessage`.
    function openMessage(bytes calldata ciphertext) external pure returns (Sealed memory message) {
        message = abi.decode(ciphertext[4:], (Sealed));
        require(uint32(bytes4(ciphertext)) == message.keyId, "MockDomainEncryption: key ID mismatch");
    }
}
