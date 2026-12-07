// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.24;

import {DomainAccessRules} from "../../src/access/DomainAccessRules.sol";

import {BridgedERC20} from "../../src/bridge/BridgedERC20.sol";
import {L1Bridge} from "../../src/bridge/L1Bridge.sol";
import {DomainBridge} from "../../src/bridge/DomainBridge.sol";
import {MessageLib} from "../../src/libraries/MessageLib.sol";
import {MerkleTreeLib} from "../helpers/MerkleTreeLib.sol";
import {DomainHub} from "../../src/DomainHub.sol";
import {DomainSpoke} from "../../src/DomainSpoke.sol";
import {TestERC20} from "../mocks/TestERC20.sol";
import {MockDomainEncryption} from "../mocks/MockDomainEncryption.sol";
import {DomainTestBase} from "../helpers/DomainTestBase.sol";
import {IDomainHub} from "../../src/interfaces/IDomain.sol";

/// @notice Full deposit and withdrawal flows through the hub, spoke, and bridge pair. The
/// sole validator (quorum 1) attests domain -> L1 batches on the checkpoint schedule.
/// forge-config: default.isolate = false
contract DepositEndToEndTest is DomainTestBase {
    uint64 internal constant CHAIN_ID = 7777;
    uint256 internal constant VALIDATOR_KEY = 0xA11CE;

    DomainHub internal hub;
    DomainSpoke internal spoke;
    MockDomainEncryption internal precompile;
    L1Bridge internal l1Bridge;
    DomainBridge internal domainBridge;
    TestERC20 internal token;

    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");
    address internal carol = makeAddr("carol");

    function setUp() public {
        // Protocol: hub on the L1, spoke for the domain, domain registered.
        hub = _deployHub(address(this));
        spoke = new DomainSpoke(CHAIN_ID, block.chainid, address(hub));
        precompile = _installEncryptionPrecompile();
        _registerDomain(hub, CHAIN_ID, VALIDATOR_KEY);

        // Application: bridge pair wired to each other.
        l1Bridge = new L1Bridge(hub, CHAIN_ID);
        domainBridge = new DomainBridge(spoke, address(l1Bridge), address(this), address(new DomainAccessRules(spoke)));
        l1Bridge.registerDomainBridge(address(domainBridge));

        token = new TestERC20();
        l1Bridge.setTokenAllowed(address(token), true);
        token.mint(alice, 1000 ether);
        vm.prank(alice);
        token.approve(address(l1Bridge), type(uint256).max);
        vm.deal(alice, 100 ether);
    }

    /// @dev Delivers the recorded deposit message onto the spoke.
    function _deliverDeposit(address recipient, uint256 amount) internal {
        uint256 nonce = spoke.nextL1Nonce();
        bytes memory data = MessageLib.encodeTransfer(recipient, address(token), amount);
        vm.prank(spoke.SYSTEM_RELAYER());
        spoke.relayL1Message(
            MessageLib.Message({
                sourceChainId: uint64(block.chainid),
                destinationChainId: CHAIN_ID,
                from: address(l1Bridge),
                to: address(domainBridge),
                data: data,
                nonce: nonce
            })
        );
        assertFalse(
            spoke.failedL1Messages(
                MessageLib.hashMessage(
                    MessageLib.Message({
                        sourceChainId: uint64(block.chainid),
                        destinationChainId: CHAIN_ID,
                        from: address(l1Bridge),
                        to: address(domainBridge),
                        data: data,
                        nonce: nonce
                    })
                )
            ),
            "deposit delivery failed"
        );
    }

    function test_multipleDepositsInOneBlock() public {
        vm.startPrank(alice);
        l1Bridge.bridgeToDomain{value: DELIVERY_FEE}(bob, address(token), 100 ether);
        l1Bridge.bridgeToDomain{value: DELIVERY_FEE}(carol, address(token), 25 ether);
        l1Bridge.bridgeToDomain{value: DELIVERY_FEE}(bob, address(token), 5 ether);
        vm.stopPrank();

        _deliverDeposit(bob, 100 ether);
        _deliverDeposit(carol, 25 ether);
        _deliverDeposit(bob, 5 ether);

        BridgedERC20 bridged = domainBridge.bridgedTokens(address(token));
        assertEq(bridged.balanceOf(bob), 105 ether);
        assertEq(bridged.balanceOf(carol), 25 ether);
        assertEq(bridged.totalSupply(), 130 ether);
        assertEq(token.balanceOf(address(l1Bridge)), 130 ether);
        assertEq(spoke.nextL1Nonce(), 3);
    }

    // ---------------------------------------------------------------------
    // Domain -> L1 (withdrawals)
    // ---------------------------------------------------------------------

    /// @dev Deposits `amount` for `recipient` on the L1 and delivers it.
    function _finalizedDeposit(address recipient, uint256 amount) internal {
        vm.prank(alice);
        l1Bridge.bridgeToDomain{value: DELIVERY_FEE}(recipient, address(token), amount);
        _deliverDeposit(recipient, amount);
    }

    function test_roundTrip() public {
        // 1. Deposit: alice locks 100 on the L1, minted to bob.
        _finalizedDeposit(bob, 100 ether);

        // 2. Withdrawal: bob burns 40, sending them to carol on the L1.
        vm.prank(bob);
        domainBridge.bridgeToL1(carol, address(token), 40 ether);

        // 3. The validator attests the batch at the next checkpoint: anchor recorded on the L1.
        bytes32[] memory leaves = _pendingLeaves(spoke);
        bytes32 anchor = _attestBatch(hub, spoke, VALIDATOR_KEY);

        // 4. Anyone finalizes the withdrawal on the L1 with preimage + proof.
        MessageLib.DomainMessage memory message = MessageLib.DomainMessage({
            sourceChainId: CHAIN_ID,
            destinationChainId: uint64(block.chainid),
            from: address(domainBridge),
            to: address(l1Bridge),
            data: MessageLib.encodeTransfer(carol, address(token), 40 ether),
            salt: precompile.saltAt(0),
            sourceNonce: 0
        });
        message.salt = bytes32(0);
        vm.expectRevert(IDomainHub.InvalidProof.selector);
        hub.relayDomainMessage(message, anchor, MerkleTreeLib.getProof(leaves, 0));
        message.salt = precompile.saltAt(0);
        assertTrue(hub.relayDomainMessage(message, anchor, MerkleTreeLib.getProof(leaves, 0)));

        // Collateral and supply stay matched: 60 locked backing 60 bridged.
        assertEq(token.balanceOf(carol), 40 ether);
        assertEq(token.balanceOf(address(l1Bridge)), 60 ether);
        assertEq(domainBridge.bridgedTokens(address(token)).balanceOf(bob), 60 ether);
        assertEq(domainBridge.bridgedTokens(address(token)).totalSupply(), 60 ether);
    }

    function test_multipleWithdrawalsInOneAnchor() public {
        _finalizedDeposit(bob, 100 ether);

        // Three withdrawals land in the same checkpoint (odd leaf count).
        vm.startPrank(bob);
        domainBridge.bridgeToL1(bob, address(token), 10 ether);
        domainBridge.bridgeToL1(carol, address(token), 20 ether);
        domainBridge.bridgeToL1(bob, address(token), 30 ether);
        vm.stopPrank();

        bytes32[] memory leaves = _pendingLeaves(spoke);
        bytes32 anchor = _attestBatch(hub, spoke, VALIDATOR_KEY);

        address[3] memory recipients = [bob, carol, bob];
        uint256[3] memory amounts = [uint256(10 ether), 20 ether, 30 ether];
        for (uint256 i = 0; i < 3; i++) {
            MessageLib.DomainMessage memory message = MessageLib.DomainMessage({
                sourceChainId: CHAIN_ID,
                destinationChainId: uint64(block.chainid),
                from: address(domainBridge),
                to: address(l1Bridge),
                data: MessageLib.encodeTransfer(recipients[i], address(token), amounts[i]),
                salt: precompile.saltAt(i),
                sourceNonce: i
            });
            assertTrue(hub.relayDomainMessage(message, anchor, MerkleTreeLib.getProof(leaves, i)));
        }

        assertEq(token.balanceOf(bob), 40 ether);
        assertEq(token.balanceOf(carol), 20 ether);
        assertEq(token.balanceOf(address(l1Bridge)), 40 ether);
        assertEq(domainBridge.bridgedTokens(address(token)).totalSupply(), 40 ether);
    }
}
