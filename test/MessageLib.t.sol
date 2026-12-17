// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {MessageLib} from "../src/libraries/MessageLib.sol";

/// @notice Pins the message hashes and payload encodings to the vectors
/// `offchain/test/conformance.test.ts` checks the TypeScript mirror against (printed by
/// `script/GenVectors.s.sol`), so a change to either implementation fails a test.
contract MessageLibTest is Test {
    /// @dev The hub `script/GenVectors.s.sol` deploys on chain 31337.
    address internal constant VECTOR_HUB = 0xf13D09eD3cbdD1C930d4de74808de1f33B6b3D4f;
    bytes32 internal constant MESSAGE_VECTOR = 0x08548102bde9d5f0068f47810b25ee91564645862dab30a200368a75a2396bd1;
    bytes32 internal constant L1_BOUND_VECTOR = 0x27e8ad5e6f4d5b622aa0afc4b7577e94a258a1cdcd0f17182deda3c83b219fc7;
    bytes32 internal constant DOMAIN_BOUND_VECTOR = 0x28d9d0284467e88ab730d203e1f2eb7d51d3768a19e0fce5b6cb63f501722092;
    bytes32 internal constant ENCRYPTION_KEY_VECTOR =
        0xb53650c112fdf1068d69822f0e5b443cb46cd1365221c843e18f045bfc33954b;
    bytes32 internal constant ALLOWLIST_UPDATE_VECTOR =
        0x2cfbc502c647e85003fa436125cd866c7330476b11b323015ebb928b173a47f4;
    bytes32 internal constant PLAINTEXT_VECTOR = 0x7a9c9eb956b730e4846f08c2553b355ef73f56830298acb60d4666b3b5f8b0ef;

    function test_hashMessage_matchesConformanceVector() public pure {
        MessageLib.Message memory message = MessageLib.Message({
            sourceChainId: 1,
            destinationChainId: 7777,
            from: address(0x1000),
            to: address(0x2000),
            data: MessageLib.encodeTransfer(address(0x3000), address(0x4000), 1e18),
            nonce: 0
        });
        assertEq(MessageLib.hashMessage(message), MESSAGE_VECTOR);

        // The same message to another domain is another message.
        message.destinationChainId = 8888;
        assertNotEq(MessageLib.hashMessage(message), MESSAGE_VECTOR);
    }

    function test_hashDomainMessage_matchesConformanceVector() public pure {
        MessageLib.DomainMessage memory message = MessageLib.DomainMessage({
            sourceChainId: 7777,
            destinationChainId: 31337,
            from: address(0x1000),
            to: address(0x2000),
            salt: bytes32(uint256(1)),
            sourceNonce: 3,
            data: MessageLib.encodeTransfer(address(0x3000), address(0x4000), 1e18)
        });
        assertEq(MessageLib.hashDomainMessage(message, 31337, VECTOR_HUB), L1_BOUND_VECTOR);

        message.destinationChainId = 8888;
        message.from = address(0);
        message.to = address(0);
        message.salt = bytes32(0);
        message.data = hex"04c0ffee";
        assertEq(MessageLib.hashDomainMessage(message, 31337, VECTOR_HUB), DOMAIN_BOUND_VECTOR);
    }

    function test_plaintext_matchesConformanceVector() public pure {
        bytes memory plaintext = MessageLib.encodePlaintext(address(0x1000), address(0x2000), hex"1234");
        assertEq(keccak256(plaintext), PLAINTEXT_VECTOR);
        (address from, address to, bytes memory data) = abi.decode(plaintext, (address, address, bytes));
        assertEq(from, address(0x1000));
        assertEq(to, address(0x2000));
        assertEq(data, hex"1234");
    }

    /// @dev The vector's key: key 1 of the X25519 suite, with `keccak256("encryption public key")`
    /// as its public key.
    function _vectorKey() internal pure returns (MessageLib.EncryptionKey memory) {
        return MessageLib.EncryptionKey({
            id: 1,
            kem: 0x0020,
            kdf: 0x0001,
            aead: 0x0001,
            publicKey: abi.encodePacked(keccak256("encryption public key"))
        });
    }

    function test_encryptionKeyPayload_matchesConformanceVector() public view {
        bytes memory data = MessageLib.encodeEncryptionKey(8888, _vectorKey());
        assertEq(keccak256(data), ENCRYPTION_KEY_VECTOR);
        (uint64 domainChainId, MessageLib.EncryptionKey memory key) = this.decodeEncryptionKey(data);
        assertEq(domainChainId, 8888);
        assertEq(abi.encode(key), abi.encode(_vectorKey()));
        assertFalse(this.isAllowlistUpdate(data));
    }

    function test_keyIdOf_readsTheFirstFourBytes() public pure {
        assertEq(MessageLib.keyIdOf(hex"00000001c0ffee"), 1);
        assertEq(MessageLib.keyIdOf(hex"ffffffff"), type(uint32).max);
        assertEq(MessageLib.keyIdOf(hex"000001"), 0);
        assertEq(MessageLib.keyIdOf(""), 0);
    }

    function test_allowlistUpdatePayload_matchesConformanceVector() public {
        address[] memory added = new address[](2);
        added[0] = address(0x1000);
        added[1] = address(0x2000);
        address[] memory removed = new address[](1);
        removed[0] = address(0x3000);
        bytes memory data = MessageLib.encodeAllowlistUpdate(
            MessageLib.AllowlistUpdate({
                nonce: 3, list: MessageLib.Allowlist.Deployers, enforced: true, added: added, removed: removed
            })
        );
        assertEq(keccak256(data), ALLOWLIST_UPDATE_VECTOR);
        assertTrue(this.isAllowlistUpdate(data));
        vm.expectRevert();
        this.decodeEncryptionKey(data);

        MessageLib.AllowlistUpdate memory update = this.decodeAllowlistUpdate(data);
        assertEq(update.nonce, 3);
        assertTrue(update.list == MessageLib.Allowlist.Deployers);
        assertTrue(update.enforced);
        assertEq(update.added, added);
        assertEq(update.removed, removed);
    }

    function test_isAllowlistUpdate_rejectsAPayloadShorterThanTheTag() public view {
        // Zero-padded to a word, these bytes are the tag.
        bytes memory prefix = abi.encodePacked(bytes24(uint192(1)));
        assertFalse(this.isAllowlistUpdate(prefix));
        assertFalse(this.isAllowlistUpdate(bytes.concat(prefix, bytes7(0))));
        assertTrue(this.isAllowlistUpdate(bytes.concat(prefix, bytes8(0))));
    }

    function isAllowlistUpdate(bytes calldata data) external pure returns (bool) {
        return MessageLib.isAllowlistUpdate(data);
    }

    function decodeAllowlistUpdate(bytes calldata data) external pure returns (MessageLib.AllowlistUpdate memory) {
        return MessageLib.decodeAllowlistUpdate(data);
    }

    function decodeEncryptionKey(bytes calldata data)
        external
        pure
        returns (uint64, MessageLib.EncryptionKey memory)
    {
        return MessageLib.decodeEncryptionKey(data);
    }
}
