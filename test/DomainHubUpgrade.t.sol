// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.24;

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {IERC1967} from "@openzeppelin/contracts/interfaces/IERC1967.sol";
import {Initializable} from "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";
import {OwnableUpgradeable} from "@openzeppelin/contracts-upgradeable/access/OwnableUpgradeable.sol";
import {DomainHub} from "../src/DomainHub.sol";
import {DomainSpoke} from "../src/DomainSpoke.sol";
import {MessageLib} from "../src/libraries/MessageLib.sol";
import {MerkleTreeLib} from "./helpers/MerkleTreeLib.sol";
import {DomainTestBase} from "./helpers/DomainTestBase.sol";
import {DomainReceiverMock} from "./DomainRelay.t.sol";
import {DomainHubV2} from "./mocks/DomainHubV2.sol";

/// @notice The hub behind its proxy: who may upgrade it, what an upgrade must keep (address,
/// state, input queue and the digest validators sign) and what it may replace.
contract DomainHubUpgradeTest is DomainTestBase {
    uint64 internal CHAIN_ID;
    uint256 internal constant VALIDATOR_KEY = 0xA11CE;
    uint256 internal constant VALIDATOR_KEY_2 = 0xB0B;
    address internal constant L1_SYSTEM_SENDER = 0x6f49a8F621353f12378d0046E7d7e4b9B249DC9e;
    bytes32 internal constant DOMAIN_HUB_STORAGE_LOCATION =
        0x82e00bc44b5d7f541e263c2ba49ba410dd18567b57ae615ff0119e673cba0d00;

    DomainHub internal hub;
    address internal implementation;

    address internal owner = makeAddr("owner");
    address internal stranger = makeAddr("stranger");
    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");

    function setUp() public {
        hub = _deployHub(owner);
        implementation = _implementation();
        CHAIN_ID = _registerDomain(hub, "primary", VALIDATOR_KEY);
        vm.deal(alice, 100 ether);
        vm.roll(100);
    }

    /// @dev The implementation the proxy delegates to, from its ERC-1967 slot.
    function _implementation() internal view returns (address) {
        return address(uint160(uint256(vm.load(address(hub), ERC1967Utils.IMPLEMENTATION_SLOT))));
    }

    function _upgrade(address newImplementation, bytes memory data) internal {
        vm.prank(owner);
        hub.upgradeToAndCall(newImplementation, data);
    }

    /// @dev Sends an update that enforces the senders list, at the hub's next allowlist nonce.
    function _updateAllowlist() internal {
        MessageLib.AllowlistUpdate memory update = MessageLib.AllowlistUpdate({
            nonce: hub.allowlistNonces(CHAIN_ID),
            list: MessageLib.Allowlist.Senders,
            enforced: true,
            added: new address[](0),
            removed: new address[](0)
        });
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(VALIDATOR_KEY, hub.allowlistUpdateDigest(CHAIN_ID, update));
        bytes[] memory signatures = new bytes[](1);
        signatures[0] = abi.encodePacked(r, s, v);
        hub.updateAllowlist{value: DELIVERY_FEE}(CHAIN_ID, update, signatures);
    }

    // ---------------------------------------------------------------------
    // Initialization
    // ---------------------------------------------------------------------

    function test_proxyIsInitializedWithItsOwner() public view {
        assertEq(hub.owner(), owner);
        assertTrue(implementation != address(hub));
        assertTrue(implementation.code.length > 0);
    }

    function test_hubCannotBeInitializedAgain() public {
        vm.prank(owner);
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        hub.initialize(stranger);
    }

    function test_implementationCannotBeInitialized() public {
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        DomainHub(implementation).initialize(stranger);
        assertEq(DomainHub(implementation).owner(), address(0));
    }

    function test_proxyRejectsZeroOwner() public {
        address fresh = address(new DomainHub());
        bytes memory initialization = abi.encodeCall(DomainHub.initialize, (address(0)));
        vm.expectRevert(abi.encodeWithSelector(OwnableUpgradeable.OwnableInvalidOwner.selector, address(0)));
        new ERC1967Proxy(fresh, initialization);
    }

    // ---------------------------------------------------------------------
    // Authorization
    // ---------------------------------------------------------------------

    function testFuzz_onlyTheOwnerUpgrades(address caller) public {
        vm.assume(caller != owner);
        vm.assume(caller != L1_SYSTEM_SENDER);
        address next = address(new DomainHubV2());
        vm.prank(caller);
        vm.expectRevert(abi.encodeWithSelector(OwnableUpgradeable.OwnableUnauthorizedAccount.selector, caller));
        hub.upgradeToAndCall(next, "");
        assertEq(_implementation(), implementation);
    }

    function test_newOwnerUpgradesAndOldOneDoesNot() public {
        address next = address(new DomainHubV2());
        vm.prank(owner);
        hub.transferOwnership(stranger);

        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(OwnableUpgradeable.OwnableUnauthorizedAccount.selector, owner));
        hub.upgradeToAndCall(next, "");

        vm.prank(stranger);
        hub.upgradeToAndCall(next, "");
        assertEq(_implementation(), next);
    }

    function test_renouncingOwnershipEndsUpgrades() public {
        address next = address(new DomainHubV2());
        vm.prank(owner);
        hub.renounceOwnership();
        assertEq(hub.owner(), address(0));

        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(OwnableUpgradeable.OwnableUnauthorizedAccount.selector, owner));
        hub.upgradeToAndCall(next, "");
        // The hub itself keeps working.
        vm.prank(alice);
        hub.sequenceToDomain{value: _sequencingFee(3)}(CHAIN_ID, hex"010203");
    }

    function test_implementationCannotBeUpgradedDirectly() public {
        address next = address(new DomainHubV2());
        vm.expectRevert(UUPSUpgradeable.UUPSUnauthorizedCallContext.selector);
        DomainHub(implementation).upgradeToAndCall(next, "");
    }

    /// @dev A contract without the upgrade function would leave the hub stuck on it.
    function test_rejectsImplementationThatCannotUpgrade() public {
        address notAHub = address(new DomainSpoke(CHAIN_ID, block.chainid, address(hub)));
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(ERC1967Utils.ERC1967InvalidImplementation.selector, notAHub));
        hub.upgradeToAndCall(notAHub, "");
        assertEq(_implementation(), implementation);
    }

    // ---------------------------------------------------------------------
    // What an upgrade keeps and replaces
    // ---------------------------------------------------------------------

    function test_upgradeEmitsUpgradedAndRunsTheMigration() public {
        address next = address(new DomainHubV2());
        vm.expectEmit(address(hub));
        emit IERC1967.Upgraded(next);
        _upgrade(next, abi.encodeCall(DomainHubV2.migrate, (42)));

        assertEq(_implementation(), next);
        assertEq(DomainHubV2(address(hub)).version(), 2);
        assertEq(DomainHubV2(address(hub)).migrated(), 42);
        // A migration runs once.
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        DomainHubV2(address(hub)).migrate(43);
    }

    function test_upgradeKeepsRegistrationsStateAndInputQueue() public {
        uint256 seqFee1 = _sequencingFee(64);
        uint256 seqFee2 = _sequencingFee(3);
        vm.startPrank(alice);
        hub.sequenceToDomain{value: seqFee1}(CHAIN_ID, new bytes(64));
        hub.sendL1Message{value: DELIVERY_FEE}(CHAIN_ID, bob, hex"c0ffee");
        vm.stopPrank();

        // Populate relayed and failed domain-origin message status before upgrading.
        DomainReceiverMock receiver = new DomainReceiverMock(hub);
        MessageLib.DomainMessage memory okMsg = MessageLib.DomainMessage({
            sourceChainId: CHAIN_ID,
            destinationChainId: uint64(block.chainid),
            from: alice,
            to: address(receiver),
            sourceNonce: 0,
            salt: TEST_SALT,
            data: hex"01"
        });
        MessageLib.DomainMessage memory failMsg = MessageLib.DomainMessage({
            sourceChainId: CHAIN_ID,
            destinationChainId: uint64(block.chainid),
            from: alice,
            to: address(receiver),
            sourceNonce: 1,
            salt: TEST_SALT,
            data: hex"02"
        });
        bytes32[] memory leaves = new bytes32[](2);
        leaves[0] = MessageLib.hashDomainMessage(okMsg, block.chainid, address(hub));
        leaves[1] = MessageLib.hashDomainMessage(failMsg, block.chainid, address(hub));
        bytes32 root = keccak256("block hash");
        bytes32 anchor = MerkleTreeLib.root(leaves);
        _attest(hub, CHAIN_ID, 100, root, anchor, _keys(VALIDATOR_KEY));

        assertTrue(hub.relayDomainMessage(okMsg, anchor, MerkleTreeLib.getProof(leaves, 0)));
        receiver.setFailure(true);
        assertFalse(hub.relayDomainMessage(failMsg, anchor, MerkleTreeLib.getProof(leaves, 1)));

        // Populate pending vote state on a 2-validator domain (registered at block 101, first checkpoint 110).
        uint64 votedChainId = _registerDomain(hub, "voted", _keys(VALIDATOR_KEY, VALIDATOR_KEY_2), 2);
        vm.roll(111);
        bytes32 pendingRoot = keccak256("pending");
        bytes32 pendingDigest = hub.stateTransitionDigest(votedChainId, 110, pendingRoot, bytes32(0));
        hub.submitStateSignature(
            votedChainId,
            110,
            pendingRoot,
            bytes32(0),
            _signTransition(hub, votedChainId, 110, pendingRoot, bytes32(0), VALIDATOR_KEY)
        );

        vm.prank(alice);
        hub.sequenceToDomain{value: seqFee2}(CHAIN_ID, hex"010203");
        _updateAllowlist();

        uint256 expectedFees = seqFee1 + DELIVERY_FEE + seqFee2 + DELIVERY_FEE;
        (uint64 head, uint64 tail) = _queueBounds(hub, CHAIN_ID);
        assertGt(head, tail);
        bytes32[] memory queueWords = new bytes32[](128 + head);
        for (uint256 i = 0; i < queueWords.length; i++) {
            queueWords[i] = bytes32(_queueWord(hub, CHAIN_ID, i));
        }

        _upgrade(address(new DomainHubV2()), abi.encodeCall(DomainHubV2.migrate, (42)));

        assertEq(DomainHubV2(address(hub)).migrated(), 42);
        assertEq(hub.owner(), owner);
        assertTrue(hub.isDomainRegistered(CHAIN_ID));
        assertEq(hub.getValidators(CHAIN_ID), _addresses(_keys(VALIDATOR_KEY)));
        assertEq(hub.quorums(CHAIN_ID), 1);
        assertEq(hub.feeRecipients(CHAIN_ID), address(this));
        assertEq(hub.checkpointIntervals(CHAIN_ID), CHECKPOINT_INTERVAL);
        assertEq(hub.maxUnattestedPeriods(CHAIN_ID), MAX_UNATTESTED_PERIODS);
        assertEq(hub.encryptionPubKeys(CHAIN_ID), _encryptionPubKey(CHAIN_ID));
        assertEq(hub.blockHashes(CHAIN_ID), root);
        assertTrue(hub.domainAnchors(CHAIN_ID, anchor));
        assertEq(hub.stateNonces(CHAIN_ID), 1);
        assertEq(hub.domainBlockNumbers(CHAIN_ID), 100);
        assertEq(hub.l1MessageCounts(CHAIN_ID), 2);
        assertEq(hub.allowlistNonces(CHAIN_ID), 1);
        assertEq(hub.accruedFees(CHAIN_ID), expectedFees);
        assertTrue(hub.relayedDomainMessages(CHAIN_ID, leaves[0]));
        assertFalse(hub.failedDomainMessages(CHAIN_ID, leaves[0]));
        assertTrue(hub.relayedDomainMessages(CHAIN_ID, leaves[1]));
        assertTrue(hub.failedDomainMessages(CHAIN_ID, leaves[1]));
        assertEq(hub.stateVotes(pendingDigest), 1);
        assertTrue(hub.hasVotedFor(pendingDigest, vm.addr(VALIDATOR_KEY)));
        assertFalse(hub.hasVotedFor(pendingDigest, vm.addr(VALIDATOR_KEY_2)));
        for (uint256 i = 0; i < queueWords.length; i++) {
            assertEq(bytes32(_queueWord(hub, CHAIN_ID, i)), queueWords[i], "queue word");
        }

        // The upgraded hub carries on from that state: messages, retries and fee withdrawals work.
        receiver.setFailure(false);
        hub.retryDomainMessage(failMsg);
        assertTrue(hub.relayedDomainMessages(CHAIN_ID, leaves[1]));
        assertFalse(hub.failedDomainMessages(CHAIN_ID, leaves[1]));

        uint256 balanceBefore = address(this).balance;
        hub.withdrawFees(CHAIN_ID);
        assertEq(address(this).balance - balanceBefore, expectedFees);
        assertEq(hub.accruedFees(CHAIN_ID), 0);

        vm.roll(block.number + 1);
        vm.prank(alice);
        hub.sendL1Message{value: DELIVERY_FEE}(CHAIN_ID, bob, hex"");
        assertEq(hub.l1MessageCounts(CHAIN_ID), 3);
    }

    /// @dev The EIP-712 domain names the proxy, so validators sign the same digest whichever
    /// implementation is behind it.
    function test_signatureMadeBeforeAnUpgradeIsAcceptedAfter() public {
        bytes32 root = keccak256("block hash");
        bytes32 digest = hub.stateTransitionDigest(CHAIN_ID, 90, root, bytes32(0));
        bytes memory signature = _signTransition(hub, CHAIN_ID, 90, root, bytes32(0), VALIDATOR_KEY);
        (,,,, address verifyingContract,,) = hub.eip712Domain();
        assertEq(verifyingContract, address(hub));

        _upgrade(address(new DomainHubV2()), "");

        assertEq(hub.stateTransitionDigest(CHAIN_ID, 90, root, bytes32(0)), digest);
        hub.submitStateSignature(CHAIN_ID, 90, root, bytes32(0), signature);
        assertEq(hub.blockHashes(CHAIN_ID), root);
    }

    /// @dev Each implementation deploys its own slot number probe.
    function test_upgradeReplacesTheSlotNumberProbe() public {
        address probe = hub.SLOT_NUMBER_PROBE();
        assertEq(probe, DomainHub(implementation).SLOT_NUMBER_PROBE());
        DomainHubV2 next = new DomainHubV2();
        _upgrade(address(next), "");
        assertEq(hub.SLOT_NUMBER_PROBE(), next.SLOT_NUMBER_PROBE());
        assertTrue(hub.SLOT_NUMBER_PROBE() != probe);
    }

    // ---------------------------------------------------------------------
    // Storage layout
    // ---------------------------------------------------------------------

    function test_erc7201NamespaceMatchesFormulaAndHoldsHubState() public {
        bytes32 expected =
            keccak256(abi.encode(uint256(keccak256("monad.domains.storage.DomainHub")) - 1)) & ~bytes32(uint256(0xff));
        assertEq(expected, DOMAIN_HUB_STORAGE_LOCATION);
        assertEq(uint256(expected) % 256, 0);

        uint256 base = uint256(expected);
        uint256 seqFee = _sequencingFee(4);
        vm.prank(alice);
        hub.sequenceToDomain{value: seqFee}(CHAIN_ID, hex"deadbeef");

        DomainReceiverMock receiver = new DomainReceiverMock(hub);
        receiver.setFailure(true);
        MessageLib.DomainMessage memory message = MessageLib.DomainMessage({
            sourceChainId: CHAIN_ID,
            destinationChainId: uint64(block.chainid),
            from: alice,
            to: address(receiver),
            sourceNonce: 0,
            salt: TEST_SALT,
            data: hex"cafe"
        });
        bytes32 messageHash = MessageLib.hashDomainMessage(message, block.chainid, address(hub));
        bytes32 root = keccak256("root");
        _attest(hub, CHAIN_ID, 100, root, messageHash, _keys(VALIDATOR_KEY));
        assertFalse(hub.relayDomainMessage(message, messageHash, new bytes32[](0)));
        _updateAllowlist();

        uint64 votedChainId = _registerDomain(hub, "erc7201", _keys(VALIDATOR_KEY, VALIDATOR_KEY_2), 2);
        vm.roll(111);
        bytes32 digest = hub.stateTransitionDigest(votedChainId, 110, keccak256("v"), bytes32(0));
        hub.submitStateSignature(
            votedChainId,
            110,
            keccak256("v"),
            bytes32(0),
            _signTransition(hub, votedChainId, 110, keccak256("v"), bytes32(0), VALIDATOR_KEY)
        );

        // +0: configs[CHAIN_ID] (packed checkpointInterval | maxUnattestedPeriods | feeRecipient, quorum at +1)
        uint256 configBase = uint256(keccak256(abi.encode(CHAIN_ID, base)));
        assertEq(uint256(vm.load(address(hub), bytes32(configBase + 1))), 1);
        // +1: blockHashes[CHAIN_ID]
        assertEq(vm.load(address(hub), keccak256(abi.encode(CHAIN_ID, base + 1))), root);
        // +2: domainAnchors[CHAIN_ID][anchor]
        assertEq(
            vm.load(address(hub), keccak256(abi.encode(messageHash, keccak256(abi.encode(CHAIN_ID, base + 2))))),
            bytes32(uint256(1))
        );
        // +3: relayedDomainMessages[CHAIN_ID][messageHash]
        assertEq(
            vm.load(address(hub), keccak256(abi.encode(messageHash, keccak256(abi.encode(CHAIN_ID, base + 3))))),
            bytes32(uint256(1))
        );
        // +4: failedDomainMessages[CHAIN_ID][messageHash]
        assertEq(
            vm.load(address(hub), keccak256(abi.encode(messageHash, keccak256(abi.encode(CHAIN_ID, base + 4))))),
            bytes32(uint256(1))
        );
        // +5: stateNonces[CHAIN_ID]
        assertEq(uint256(vm.load(address(hub), keccak256(abi.encode(CHAIN_ID, base + 5)))), 1);
        // +6: domainBlockNumbers[CHAIN_ID]
        assertEq(uint256(vm.load(address(hub), keccak256(abi.encode(CHAIN_ID, base + 6)))), 100);
        // +7: stateVotes[digest]
        assertEq(vm.load(address(hub), keccak256(abi.encode(digest, base + 7))), bytes32(uint256(1)));
        // +8: hasVotedFor[digest][validator]
        assertEq(
            vm.load(
                address(hub), keccak256(abi.encode(vm.addr(VALIDATOR_KEY), keccak256(abi.encode(digest, base + 8))))
            ),
            bytes32(uint256(1))
        );
        // +9: accruedFees[CHAIN_ID]
        assertEq(uint256(vm.load(address(hub), keccak256(abi.encode(CHAIN_ID, base + 9)))), seqFee + DELIVERY_FEE);
        // +10: allowlistNonces[CHAIN_ID]
        assertEq(uint256(vm.load(address(hub), keccak256(abi.encode(CHAIN_ID, base + 10)))), 1);
    }

    function test_hubWritesNoSequentialSlotsAndIsolatesSubclassStorage() public {
        vm.startPrank(alice);
        hub.sequenceToDomain{value: _sequencingFee(4)}(CHAIN_ID, hex"01020304");
        hub.sendL1Message{value: DELIVERY_FEE}(CHAIN_ID, bob, hex"aa");
        vm.stopPrank();
        _attest(hub, CHAIN_ID, 100, keccak256("r"), keccak256("a"), _keys(VALIDATOR_KEY));
        _updateAllowlist();

        // Neither EIP-712's unused fallback slots (0..1) nor any subsequent sequential slot is written.
        for (uint256 slot = 0; slot < 32; slot++) {
            assertEq(vm.load(address(hub), bytes32(slot)), bytes32(0));
        }

        // Upgrading to a subclass with a sequential state variable writes only slot 2 without collisions.
        _upgrade(address(new DomainHubV2()), abi.encodeCall(DomainHubV2.migrate, (99)));
        assertEq(vm.load(address(hub), bytes32(uint256(0))), bytes32(0));
        assertEq(vm.load(address(hub), bytes32(uint256(1))), bytes32(0));
        assertEq(uint256(vm.load(address(hub), bytes32(uint256(2)))), 99);
        assertEq(hub.blockHashes(CHAIN_ID), keccak256("r"));
        assertTrue(hub.domainAnchors(CHAIN_ID, keccak256("a")));
    }
}
