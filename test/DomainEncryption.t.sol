// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.24;

import {DomainHub} from "../src/DomainHub.sol";
import {DomainSpoke} from "../src/DomainSpoke.sol";
import {IDomainEncryption} from "../src/interfaces/IDomainEncryption.sol";
import {MessageLib} from "../src/libraries/MessageLib.sol";
import {MockDomainEncryption} from "./mocks/MockDomainEncryption.sol";
import {SealedRecipientReceiver} from "./mocks/SealedRecipientReceiver.sol";
import {DomainTestBase} from "./helpers/DomainTestBase.sol";

/// @notice The encryption precompile's interface, and a sealed blob in use: an L1 message carries
/// an amount and a recipient that only the receiving contract on a domain can open. The mock plays
/// the precompile, so this checks the receiver and the message layout that the e2e script runs
/// against a real client.
contract DomainEncryptionTest is DomainTestBase {
    uint64 internal constant A = 7777;
    uint64 internal constant B = 8888;
    uint256 internal constant L1 = 1;
    uint256 internal constant KEY = 0xA11CE;
    DomainHub internal hub;
    DomainSpoke internal spokeA;
    DomainSpoke internal spokeB;
    MockDomainEncryption internal precompile;
    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");

    function setUp() public {
        vm.chainId(L1);
        hub = _deployHub(address(this));
        _registerDomain(hub, A, KEY);
        _registerDomain(hub, B, KEY);
        spokeA = new DomainSpoke(A, L1, address(hub));
        spokeB = new DomainSpoke(B, L1, address(hub));
        precompile = _installEncryptionPrecompile();
        // The mock seals to keys a spoke holds: spoke A holds B's, the key alice reads from the hub.
        _deliverEncryptionPubKey(hub, spokeA, B);
        vm.deal(alice, 1 ether);
    }

    function test_selectorsMatchTheClient() public pure {
        assertEq(bytes32(IDomainEncryption.sealMessage.selector), bytes32(bytes4(0x5760b04f)));
        assertEq(bytes32(IDomainEncryption.salt.selector), bytes32(bytes4(0xbfa0b133)));
        assertEq(bytes32(IDomainEncryption.seal.selector), bytes32(bytes4(0x607c42c9)));
        assertEq(bytes32(IDomainEncryption.unseal.selector), bytes32(bytes4(0x8f5b97f5)));
    }

    function test_receiverOpensOnlyTheSealedRecipient() public {
        SealedRecipientReceiver receiver = new SealedRecipientReceiver(address(spokeB));
        bytes memory sealedBob = _sealBobFor(address(receiver), receiver.APP_CONTEXT());
        MessageLib.Message memory message = _sendFromL1(address(receiver), abi.encode(uint256(15), sealedBob));
        assertFalse(spokeB.failedL1Messages(MessageLib.hashMessage(message)));
        assertEq(receiver.amount(), 15);
        assertEq(receiver.recipient(), bob);
    }

    /// @dev Plays alice sealing bob's address offchain for contract `to` on domain B, then runs the
    /// mock as domain B's precompile.
    function _sealBobFor(address to, bytes memory appContext) internal returns (bytes memory sealedBlob) {
        precompile.setSpoke(address(spokeA));
        sealedBlob = precompile.seal(abi.encode(bob), B, to, appContext);
        precompile.setSpoke(address(spokeB));
    }

    /// @dev Alice sends `data` from the L1 to `target` on domain B, and B's client delivers it.
    function _sendFromL1(address target, bytes memory data) internal returns (MessageLib.Message memory message) {
        uint256 nonce = hub.l1MessageCounts(B);
        vm.prank(alice);
        hub.sendL1Message{value: hub.minDeliveryFee(data.length)}(B, target, data);
        message = MessageLib.Message({
            sourceChainId: uint64(L1), destinationChainId: B, from: alice, to: target, data: data, nonce: nonce
        });
        vm.prank(spokeB.SYSTEM_RELAYER());
        spokeB.relayL1Message(message);
    }
}
