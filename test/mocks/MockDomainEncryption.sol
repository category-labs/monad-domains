// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {IDomainSpoke} from "../../src/interfaces/IDomain.sol";
import {IDomainEncryption} from "../../src/interfaces/IDomainEncryption.sol";
import {MessageLib} from "../../src/libraries/MessageLib.sol";

/// @dev Test double for the encryption precompile, etched at `DOMAIN_ENCRYPTION_PRECOMPILE`.
/// Reads the destination's key from the calling spoke's raw storage, as the client does, and
/// "seals" by prefixing the plaintext with the sealer, its domain, the destination, the
/// sequence number and the key's suite and hash, all behind the key's id, so a test can open
/// the ciphertext with `openMessage`. Every salt is the one it was deployed with.
contract MockDomainEncryption is IDomainEncryption {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    /// @dev Slot of the spoke's `_encryptionKeys` mapping.
    uint256 private constant ENCRYPTION_KEYS_SLOT = 7;
    bytes32 private immutable SALT;

    /// @dev What `openMessage` recovers from a ciphertext.
    struct Opened {
        uint32 keyId;
        address sealer;
        uint64 sourceChainId;
        uint64 destinationChainId;
        uint256 sequenceNumber;
        uint16 kem;
        uint16 kdf;
        uint16 aead;
        bytes32 publicKeyHash;
        bytes plaintext;
    }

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
        (uint32 keyId, MessageLib.EncryptionKey memory key) = loadKey(msg.sender, destinationChainId);
        require(keyId != 0, "MockDomainEncryption: unknown encryption key");
        seals++;
        Binding memory binding = Binding({
            sealer: msg.sender,
            sourceChainId: IDomainSpoke(msg.sender).DOMAIN_CHAIN_ID(),
            destinationChainId: destinationChainId,
            sequenceNumber: sequenceNumber,
            kem: key.kem,
            kdf: key.kdf,
            aead: key.aead,
            publicKeyHash: keccak256(key.publicKey)
        });
        return abi.encodePacked(keyId, abi.encode(binding, plaintext));
    }

    /// @dev Decodes `spoke`'s key for `domainChainId` from raw storage the way the client must:
    /// the packed id and suite word, then the public key in Solidity's `bytes` layout.
    function loadKey(address spoke, uint64 domainChainId)
        public
        view
        returns (uint32 keyId, MessageLib.EncryptionKey memory key)
    {
        uint256 base = uint256(keccak256(abi.encode(uint256(domainChainId), ENCRYPTION_KEYS_SLOT)));
        uint256 head = uint256(VM.load(spoke, bytes32(base)));
        keyId = uint32(head);
        key.kem = uint16(head >> 32);
        key.kdf = uint16(head >> 48);
        key.aead = uint16(head >> 64);
        uint256 lengthWord = uint256(VM.load(spoke, bytes32(base + 1)));
        if (lengthWord & 1 == 0) {
            // Short form: at most 31 bytes, stored in the high bytes of the length word.
            uint256 length = (lengthWord & 0xff) / 2;
            key.publicKey = new bytes(length);
            bytes32 data = bytes32(lengthWord);
            for (uint256 i = 0; i < length; i++) {
                key.publicKey[i] = data[i];
            }
        } else {
            // Long form: the length word holds `2 * length + 1`, the data starts at its hash.
            uint256 length = (lengthWord - 1) / 2;
            key.publicKey = new bytes(length);
            uint256 dataSlot = uint256(keccak256(abi.encode(base + 1)));
            for (uint256 i = 0; i < length; i += 32) {
                bytes32 word = VM.load(spoke, bytes32(dataSlot + i / 32));
                for (uint256 j = 0; j < 32 && i + j < length; j++) {
                    key.publicKey[i + j] = word[j];
                }
            }
        }
    }

    /// @dev The fields `sealMessage` puts ahead of the plaintext; all static, so they encode
    /// as if listed one by one.
    struct Binding {
        address sealer;
        uint64 sourceChainId;
        uint64 destinationChainId;
        uint256 sequenceNumber;
        uint16 kem;
        uint16 kdf;
        uint16 aead;
        bytes32 publicKeyHash;
    }

    /// @dev Opens a ciphertext produced by `sealMessage`.
    function openMessage(bytes calldata ciphertext) external pure returns (Opened memory opened) {
        opened.keyId = uint32(bytes4(ciphertext[:4]));
        Binding memory binding;
        (binding, opened.plaintext) = abi.decode(ciphertext[4:], (Binding, bytes));
        opened.sealer = binding.sealer;
        opened.sourceChainId = binding.sourceChainId;
        opened.destinationChainId = binding.destinationChainId;
        opened.sequenceNumber = binding.sequenceNumber;
        opened.kem = binding.kem;
        opened.kdf = binding.kdf;
        opened.aead = binding.aead;
        opened.publicKeyHash = binding.publicKeyHash;
    }
}
