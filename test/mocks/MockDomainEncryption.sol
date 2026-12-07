// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {DOMAIN_SPOKE, IDomainSpoke} from "../../src/interfaces/IDomain.sol";
import {IDomainEncryption} from "../../src/interfaces/IDomainEncryption.sol";

/// @dev Test double for the encryption precompile, etched at `DOMAIN_ENCRYPTION_PRECOMPILE`.
/// Reads the destination's key from the calling spoke's storage, as the client does, and
/// "seals" by prefixing the plaintext with the sealer, its domain, the destination, the
/// sequence number and the key, so a test can open the ciphertext with `openMessage`. Hands
/// out salts in a fixed sequence, `saltAt(0)`, `saltAt(1)`, ..., so a test can predict them.
/// Blobs are not encrypted either, but `unseal` opens one only where the precompile would: on
/// the domain it was sealed for, for the contract named as `to`, and with the same
/// `appContext`. For blobs it plays the domain of `spoke`, which `setSpoke` sets.
contract MockDomainEncryption is IDomainEncryption {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    /// @dev Slot of the spoke's `encryptionPubKeys` mapping.
    uint256 private constant ENCRYPTION_PUB_KEYS_SLOT = 7;

    /// @dev Number of successful seals.
    uint256 public seals;
    /// @dev Number of salts handed out.
    uint256 public salts;
    /// @dev Number of blobs sealed, which makes every sealed blob different.
    uint256 public blobSeals;
    /// @dev The spoke whose keys `seal` uses and whose domain `unseal` runs on, as the client
    /// uses its genesis spoke. `DOMAIN_SPOKE` unless set.
    address public spoke;

    function salt() external returns (bytes32) {
        return saltAt(salts++);
    }

    /// @dev The salt that call `index` of `salt`, counting from zero, returns.
    function saltAt(uint256 index) public pure returns (bytes32) {
        return keccak256(abi.encode("salt", index));
    }

    function sealMessage(uint64 destinationChainId, uint256 sequenceNumber, bytes calldata plaintext)
        external
        returns (bytes memory ciphertext)
    {
        bytes32 encryptionPubKey = _encryptionPubKey(msg.sender, destinationChainId);
        require(encryptionPubKey != bytes32(0), "MockDomainEncryption: unknown encryption public key");
        seals++;
        return abi.encode(
            msg.sender,
            IDomainSpoke(msg.sender).DOMAIN_CHAIN_ID(),
            destinationChainId,
            sequenceNumber,
            encryptionPubKey,
            plaintext
        );
    }

    /// @dev Opens a ciphertext produced by `sealMessage`.
    function openMessage(bytes calldata ciphertext)
        external
        pure
        returns (
            address sealer,
            uint64 sourceChainId,
            uint64 destinationChainId,
            uint256 sequenceNumber,
            bytes32 encryptionPubKey,
            bytes memory plaintext
        )
    {
        return abi.decode(ciphertext, (address, uint64, uint64, uint256, bytes32, bytes));
    }

    function setSpoke(address newSpoke) external {
        spoke = newSpoke;
    }

    function seal(bytes calldata blob, uint64 destinationChainId, address to, bytes calldata appContext)
        external
        returns (bytes memory sealedBlob)
    {
        require(
            _encryptionPubKey(_spoke(), destinationChainId) != bytes32(0),
            "MockDomainEncryption: unknown encryption public key"
        );
        return abi.encode(blobSeals++, destinationChainId, to, appContext, blob);
    }

    function unseal(bytes calldata sealedBlob, bytes calldata appContext) external view returns (bytes memory blob) {
        (, uint64 destinationChainId, address to, bytes memory sealedContext, bytes memory opened) =
            abi.decode(sealedBlob, (uint256, uint64, address, bytes, bytes));
        // As in the client, a blob that does not open reverts with no data.
        require(destinationChainId == IDomainSpoke(_spoke()).DOMAIN_CHAIN_ID());
        require(msg.sender == to);
        require(keccak256(sealedContext) == keccak256(appContext));
        return opened;
    }

    function _spoke() private view returns (address) {
        return spoke == address(0) ? DOMAIN_SPOKE : spoke;
    }

    function _encryptionPubKey(address keyHolder, uint64 domainChainId) private view returns (bytes32) {
        return VM.load(keyHolder, keccak256(abi.encode(uint256(domainChainId), ENCRYPTION_PUB_KEYS_SLOT)));
    }
}
