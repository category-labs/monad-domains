// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.24;

import {IDomainHub, IDomainSpoke, DOMAIN_SPOKE} from "../src/interfaces/IDomain.sol";
import {IDomainAccessControl} from "../src/interfaces/IDomainAccessControl.sol";
import {IDomainMessageReceiver} from "../src/interfaces/IDomainMessageReceiver.sol";
import {MessageLib} from "../src/libraries/MessageLib.sol";
import {DomainHub} from "../src/DomainHub.sol";
import {DomainSpoke} from "../src/DomainSpoke.sol";
import {DomainTestBase} from "./helpers/DomainTestBase.sol";

/// @notice The domain allowlists: a quorum of validators approves an update on the hub, which
/// sends it to the spoke as a message of its own.
/// forge-config: default.isolate = false
contract DomainAllowlistTest is DomainTestBase {
    uint64 internal CHAIN_ID;

    // Validator private keys of the registered set; the quorum is two.
    uint256 internal constant K1 = 0xA11CE;
    uint256 internal constant K2 = 0xB0B;
    uint256 internal constant K3 = 0xC0DE;

    MessageLib.Allowlist internal constant SENDERS = MessageLib.Allowlist.Senders;
    MessageLib.Allowlist internal constant DEPLOYERS = MessageLib.Allowlist.Deployers;

    DomainHub internal hub;
    DomainSpoke internal spoke;

    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");
    address internal stranger = makeAddr("stranger");

    function setUp() public {
        hub = _deployHub(address(this));
        CHAIN_ID = _registerDomain(hub, "primary", _keys(K1, K2, K3), 2);
        spoke = new DomainSpoke(CHAIN_ID, block.chainid, address(hub));
        vm.deal(stranger, 100 ether);
    }

    // ---------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------

    function _accounts() internal pure returns (address[] memory) {
        return new address[](0);
    }

    function _accounts(address a) internal pure returns (address[] memory accounts) {
        accounts = new address[](1);
        accounts[0] = a;
    }

    function _accounts(address a, address b) internal pure returns (address[] memory accounts) {
        accounts = new address[](2);
        accounts[0] = a;
        accounts[1] = b;
    }

    /// @dev An update at the hub's next allowlist nonce.
    function _update(MessageLib.Allowlist list, bool enforced, address[] memory added, address[] memory removed)
        internal
        view
        returns (MessageLib.AllowlistUpdate memory)
    {
        return MessageLib.AllowlistUpdate({
            nonce: hub.allowlistNonces(CHAIN_ID), list: list, enforced: enforced, added: added, removed: removed
        });
    }

    /// @dev Signatures of `keys` over `update` for `chainId`, ordered by signer address.
    function _sign(uint64 chainId, MessageLib.AllowlistUpdate memory update, uint256[] memory keys)
        internal
        view
        returns (bytes[] memory signatures)
    {
        for (uint256 i = 1; i < keys.length; i++) {
            for (uint256 j = i; j > 0 && vm.addr(keys[j - 1]) > vm.addr(keys[j]); j--) {
                (keys[j - 1], keys[j]) = (keys[j], keys[j - 1]);
            }
        }
        bytes32 digest = hub.allowlistUpdateDigest(chainId, update);
        signatures = new bytes[](keys.length);
        for (uint256 i = 0; i < keys.length; i++) {
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(keys[i], digest);
            signatures[i] = abi.encodePacked(r, s, v);
        }
    }

    /// @dev Sends `update` through the hub with a quorum of signatures and a delivery fee, and
    /// returns the delivery the client derives from it. The test's spoke stands in for the one
    /// at `DOMAIN_SPOKE`.
    function _send(MessageLib.AllowlistUpdate memory update) internal returns (MessageLib.Message memory) {
        return _send(update, DELIVERY_FEE);
    }

    function _send(MessageLib.AllowlistUpdate memory update, uint256 fee) internal returns (MessageLib.Message memory) {
        uint256 nonce = hub.l1MessageCounts(CHAIN_ID);
        hub.updateAllowlist{value: fee}(CHAIN_ID, update, _sign(CHAIN_ID, update, _keys(K1, K2)));
        return MessageLib.Message({
            sourceChainId: uint64(vm.getChainId()),
            destinationChainId: CHAIN_ID,
            from: address(hub),
            to: address(spoke),
            data: MessageLib.encodeAllowlistUpdate(update),
            nonce: nonce
        });
    }

    function _deliver(MessageLib.Message memory message) internal {
        vm.prank(spoke.SYSTEM_RELAYER());
        spoke.relayL1Message(message);
        assertFalse(spoke.failedL1Messages(MessageLib.hashMessage(message)), "delivery failed");
    }

    function _apply(MessageLib.Allowlist list, bool enforced, address[] memory added, address[] memory removed)
        internal
    {
        _deliver(_send(_update(list, enforced, added, removed)));
    }

    /// @dev Intrinsic gas of a transaction with `input` as its data, which its gas limit pays
    /// before any of it reaches the spoke.
    function _intrinsicGas(bytes memory input) internal pure returns (uint256 gas) {
        gas = 21_000;
        for (uint256 i = 0; i < input.length; i++) {
            gas += input[i] == 0 ? 4 : 16;
        }
    }

    // ---------------------------------------------------------------------
    // Hub: approving an update
    // ---------------------------------------------------------------------

    function test_updateAllowlist_recordsAHubMessageToTheSpoke() public {
        MessageLib.AllowlistUpdate memory update = _update(SENDERS, true, _accounts(alice, bob), _accounts());
        bytes memory data = MessageLib.encodeAllowlistUpdate(update);
        bytes[] memory signatures = _sign(CHAIN_ID, update, _keys(K1, K3));
        uint256 fee = DELIVERY_FEE;
        bytes32 messageHash = MessageLib.hashMessage(
            MessageLib.Message({
                sourceChainId: uint64(block.chainid),
                destinationChainId: CHAIN_ID,
                from: address(hub),
                to: DOMAIN_SPOKE,
                data: data,
                nonce: 0
            })
        );

        vm.expectEmit(address(hub));
        emit IDomainHub.L1MessageRecorded(
            CHAIN_ID, uint64(block.chainid), address(hub), DOMAIN_SPOKE, data, 0, fee, messageHash
        );
        vm.prank(stranger); // anyone may submit the signatures, paying the delivery
        hub.updateAllowlist{value: fee}(CHAIN_ID, update, signatures);
        assertEq(hub.allowlistNonces(CHAIN_ID), 1);
        assertEq(hub.l1MessageCounts(CHAIN_ID), 1);
        assertEq(hub.accruedFees(CHAIN_ID), fee);
    }

    function test_updateAllowlist_acceptsMoreSignaturesThanTheQuorum() public {
        MessageLib.AllowlistUpdate memory update = _update(DEPLOYERS, true, _accounts(alice), _accounts());
        hub.updateAllowlist{value: DELIVERY_FEE}(CHAIN_ID, update, _sign(CHAIN_ID, update, _keys(K1, K2, K3)));
        assertEq(hub.allowlistNonces(CHAIN_ID), 1);
    }

    function test_updateAllowlist_rejectsFewerSignaturesThanTheQuorum() public {
        MessageLib.AllowlistUpdate memory update = _update(SENDERS, true, _accounts(alice), _accounts());
        bytes[] memory signatures = _sign(CHAIN_ID, update, _keys(K1));
        vm.expectRevert(abi.encodeWithSelector(IDomainHub.QuorumNotReached.selector, 2));
        hub.updateAllowlist{value: DELIVERY_FEE}(CHAIN_ID, update, signatures);
        vm.expectRevert(abi.encodeWithSelector(IDomainHub.QuorumNotReached.selector, 2));
        hub.updateAllowlist{value: DELIVERY_FEE}(CHAIN_ID, update, new bytes[](0));
    }

    function test_updateAllowlist_rejectsRepeatedAndUnorderedSigners() public {
        MessageLib.AllowlistUpdate memory update = _update(SENDERS, true, _accounts(alice), _accounts());
        bytes[] memory signatures = _sign(CHAIN_ID, update, _keys(K1, K2));

        bytes[] memory repeated = new bytes[](2);
        repeated[0] = signatures[0];
        repeated[1] = signatures[0];
        vm.expectRevert(IDomainHub.SignersNotAscending.selector);
        hub.updateAllowlist{value: DELIVERY_FEE}(CHAIN_ID, update, repeated);

        bytes[] memory unordered = new bytes[](2);
        unordered[0] = signatures[1];
        unordered[1] = signatures[0];
        vm.expectRevert(IDomainHub.SignersNotAscending.selector);
        hub.updateAllowlist{value: DELIVERY_FEE}(CHAIN_ID, update, unordered);
    }

    function test_updateAllowlist_rejectsANonValidatorSigner() public {
        uint256 outsider = 0xBAD;
        MessageLib.AllowlistUpdate memory update = _update(SENDERS, true, _accounts(alice), _accounts());
        bytes[] memory signatures = _sign(CHAIN_ID, update, _keys(K1, outsider));
        vm.expectRevert(abi.encodeWithSelector(IDomainHub.NotValidator.selector, vm.addr(outsider)));
        hub.updateAllowlist{value: DELIVERY_FEE}(CHAIN_ID, update, signatures);
    }

    function test_updateAllowlist_rejectsSignaturesOverAnotherUpdate() public {
        MessageLib.AllowlistUpdate memory update = _update(SENDERS, true, _accounts(alice), _accounts());
        bytes[] memory signatures = _sign(CHAIN_ID, update, _keys(K1, K2));

        // Each field the validators signed is bound: the signatures recover to other accounts.
        update.added = _accounts(bob);
        vm.expectPartialRevert(IDomainHub.NotValidator.selector);
        hub.updateAllowlist{value: DELIVERY_FEE}(CHAIN_ID, update, signatures);
        update.added = _accounts(alice);

        update.list = DEPLOYERS;
        vm.expectPartialRevert(IDomainHub.NotValidator.selector);
        hub.updateAllowlist{value: DELIVERY_FEE}(CHAIN_ID, update, signatures);
        update.list = SENDERS;

        update.enforced = false;
        vm.expectPartialRevert(IDomainHub.NotValidator.selector);
        hub.updateAllowlist{value: DELIVERY_FEE}(CHAIN_ID, update, signatures);
        update.enforced = true;

        update.removed = _accounts(bob);
        vm.expectPartialRevert(IDomainHub.NotValidator.selector);
        hub.updateAllowlist{value: DELIVERY_FEE}(CHAIN_ID, update, signatures);
        update.removed = _accounts();

        // Nor do they approve the same update for another domain with the same validators.
        uint64 other = _registerDomain(hub, "other", _keys(K1, K2, K3), 2);
        vm.expectPartialRevert(IDomainHub.NotValidator.selector);
        hub.updateAllowlist{value: DELIVERY_FEE}(other, update, signatures);

        hub.updateAllowlist{value: DELIVERY_FEE}(CHAIN_ID, update, signatures);
    }

    function test_updateAllowlist_rejectsAWrongNonceAndAReplay() public {
        MessageLib.AllowlistUpdate memory update = _update(SENDERS, true, _accounts(alice), _accounts());
        update.nonce = 1;
        bytes[] memory early = _sign(CHAIN_ID, update, _keys(K1, K2));
        vm.expectRevert(abi.encodeWithSelector(IDomainHub.AllowlistNonceMismatch.selector, 0));
        hub.updateAllowlist{value: DELIVERY_FEE}(CHAIN_ID, update, early);

        update.nonce = 0;
        bytes[] memory signatures = _sign(CHAIN_ID, update, _keys(K1, K2));
        hub.updateAllowlist{value: DELIVERY_FEE}(CHAIN_ID, update, signatures);
        vm.expectRevert(abi.encodeWithSelector(IDomainHub.AllowlistNonceMismatch.selector, 1));
        hub.updateAllowlist{value: DELIVERY_FEE}(CHAIN_ID, update, signatures);
        assertEq(hub.l1MessageCounts(CHAIN_ID), 1);
    }

    function test_updateAllowlist_rejectsAnUnregisteredDomain() public {
        MessageLib.AllowlistUpdate memory update = _update(SENDERS, true, _accounts(alice), _accounts());
        vm.expectRevert(abi.encodeWithSelector(IDomainHub.DomainNotRegistered.selector, uint64(9999)));
        hub.updateAllowlist{value: DELIVERY_FEE}(9999, update, new bytes[](0));
    }

    function test_updateAllowlist_rejectsAFeeBelowTheMinimum() public {
        MessageLib.AllowlistUpdate memory update = _update(SENDERS, true, _accounts(alice, bob), _accounts(stranger));
        bytes[] memory signatures = _sign(CHAIN_ID, update, _keys(K1, K2));
        uint256 dataLength = MessageLib.encodeAllowlistUpdate(update).length;
        uint256 minimum = hub.minAllowlistUpdateFee(dataLength, 3);
        assertEq(minimum, hub.minDeliveryFee(dataLength) + 3 * 32_000 * hub.DOMAIN_GAS_PRICE());
        vm.expectRevert(abi.encodeWithSelector(IDomainHub.DeliveryFeeTooLow.selector, minimum));
        hub.updateAllowlist{value: minimum - 1}(CHAIN_ID, update, signatures);
        assertEq(hub.allowlistNonces(CHAIN_ID), 0);
        hub.updateAllowlist{value: minimum}(CHAIN_ID, update, signatures);
    }

    function test_allowlistUpdateDigest_isTheEIP712Digest() public view {
        MessageLib.AllowlistUpdate memory update = MessageLib.AllowlistUpdate({
            nonce: 3, list: DEPLOYERS, enforced: true, added: _accounts(alice, bob), removed: _accounts(stranger)
        });
        bytes32 structHash = keccak256(
            abi.encode(
                keccak256(
                    "AllowlistUpdate(uint64 domainChainId,uint256 nonce,uint8 list,bool enforced,address[] added,address[] removed)"
                ),
                CHAIN_ID,
                uint256(3),
                uint8(1),
                true,
                keccak256(abi.encode(alice, bob)),
                keccak256(abi.encode(stranger))
            )
        );
        bytes32 domainSeparator = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("MonadDomainHub"),
                keccak256("1"),
                block.chainid,
                address(hub)
            )
        );
        assertEq(
            hub.allowlistUpdateDigest(CHAIN_ID, update),
            keccak256(abi.encodePacked("\x19\x01", domainSeparator, structHash))
        );
    }

    // ---------------------------------------------------------------------
    // Spoke: applying an update
    // ---------------------------------------------------------------------

    function test_allowlistUpdate_isAppliedFromAHubDelivery() public {
        assertTrue(spoke.isAllowed(SENDERS, stranger));

        MessageLib.AllowlistUpdate memory update = _update(SENDERS, true, _accounts(alice, bob), _accounts());
        MessageLib.Message memory message = _send(update);
        vm.expectEmit(address(spoke));
        emit IDomainAccessControl.AllowlistUpdated(SENDERS, 0, true, update.added, update.removed);
        _deliver(message);

        assertTrue(spoke.allowlistEnforced(SENDERS));
        assertTrue(spoke.allowlists(SENDERS, alice));
        assertTrue(spoke.allowlists(SENDERS, bob));
        assertEq(spoke.nextAllowlistNonce(), 1);
        assertTrue(spoke.isAllowed(SENDERS, alice));
        assertFalse(spoke.isAllowed(SENDERS, stranger));
    }

    function test_allowlistUpdate_removesAccountsAndLiftsEnforcement() public {
        _apply(SENDERS, true, _accounts(alice, bob), _accounts());

        _apply(SENDERS, true, _accounts(), _accounts(bob));
        assertTrue(spoke.isAllowed(SENDERS, alice));
        assertFalse(spoke.isAllowed(SENDERS, bob));

        // A list that is not enforced admits everyone and keeps its entries.
        _apply(SENDERS, false, _accounts(), _accounts());
        assertTrue(spoke.isAllowed(SENDERS, bob));
        assertTrue(spoke.allowlists(SENDERS, alice));
        assertFalse(spoke.allowlists(SENDERS, bob));
        assertEq(spoke.nextAllowlistNonce(), 3);
    }

    function test_allowlistUpdate_addsAndRemovesAtOnce() public {
        _apply(SENDERS, true, _accounts(alice), _accounts());

        _apply(SENDERS, true, _accounts(bob), _accounts(alice));
        assertFalse(spoke.isAllowed(SENDERS, alice));
        assertTrue(spoke.isAllowed(SENDERS, bob));

        // An account in both ends up off the list.
        _apply(SENDERS, true, _accounts(alice, stranger), _accounts(stranger, bob));
        assertTrue(spoke.allowlists(SENDERS, alice));
        assertFalse(spoke.allowlists(SENDERS, stranger));
        assertFalse(spoke.allowlists(SENDERS, bob));
    }

    /// @dev Whoever submits an update chooses its fee, so the least the hub accepts must buy a
    /// delivery that stores it. An update of new accounts into untouched storage costs the most.
    function test_allowlistUpdate_isAppliedAtTheMinimumFee() public {
        uint256 gasPrice = hub.DOMAIN_GAS_PRICE();
        uint256 emptyLength = MessageLib.encodeAllowlistUpdate(_update(SENDERS, true, _accounts(), _accounts())).length;
        // The most accounts whose delivery a domain block's gas admits.
        uint256 most = (hub.DOMAIN_BLOCK_GAS_LIMIT() - hub.minDeliveryFee(emptyLength) / gasPrice)
            / (hub.ALLOWLIST_GAS_PER_ACCOUNT() + 32 * hub.DELIVERY_GAS_PER_BYTE());
        uint256[6] memory sizes = [0, 1, 3, 100, 1000, most];

        for (uint256 s = 0; s < sizes.length; s++) {
            uint256 snapshot = vm.snapshotState();
            address[] memory added = new address[](sizes[s]);
            for (uint256 i = 0; i < added.length; i++) {
                added[i] = address(uint160(uint256(keccak256(abi.encode(i)))));
            }
            MessageLib.AllowlistUpdate memory update = _update(SENDERS, true, added, _accounts());
            uint256 minimum = hub.minAllowlistUpdateFee(MessageLib.encodeAllowlistUpdate(update).length, added.length);
            MessageLib.Message memory message = _send(update, minimum);

            uint256 intrinsicGas = _intrinsicGas(abi.encodeCall(spoke.relayL1Message, (message)));
            vm.cool(address(spoke));
            vm.prank(spoke.SYSTEM_RELAYER());
            spoke.relayL1Message{gas: minimum / gasPrice - intrinsicGas}(message);

            assertFalse(spoke.failedL1Messages(MessageLib.hashMessage(message)), vm.toString(sizes[s]));
            assertTrue(spoke.allowlistEnforced(SENDERS));
            assertEq(spoke.nextAllowlistNonce(), 1);
            if (added.length != 0) assertTrue(spoke.allowlists(SENDERS, added[added.length - 1]));
            vm.revertToState(snapshot);
        }
    }

    function test_allowlists_areIndependent() public {
        _apply(SENDERS, true, _accounts(alice, bob), _accounts());
        _apply(DEPLOYERS, true, _accounts(alice), _accounts());

        assertTrue(spoke.isAllowed(DEPLOYERS, alice));
        assertFalse(spoke.isAllowed(DEPLOYERS, bob));
        assertTrue(spoke.isAllowed(SENDERS, bob));

        _apply(SENDERS, false, _accounts(), _accounts());
        assertTrue(spoke.allowlistEnforced(DEPLOYERS));
        assertFalse(spoke.isAllowed(DEPLOYERS, bob));
    }

    function test_allowlistUpdate_isAppliedOnlyFromAHubDelivery() public {
        bytes memory data = MessageLib.encodeAllowlistUpdate(_update(SENDERS, true, _accounts(alice), _accounts()));

        vm.prank(address(hub));
        vm.expectRevert(abi.encodeWithSelector(IDomainAccessControl.Unauthorized.selector, address(hub)));
        spoke.onDomainMessage(uint64(block.chainid), address(hub), data);

        MessageLib.Message memory fromAlice = MessageLib.Message({
            sourceChainId: uint64(block.chainid),
            destinationChainId: CHAIN_ID,
            from: alice,
            to: address(spoke),
            data: data,
            nonce: 0
        });
        MessageLib.Message memory fromAnotherDomain = MessageLib.Message({
            sourceChainId: 8888,
            destinationChainId: CHAIN_ID,
            from: address(hub),
            to: address(spoke),
            data: data,
            nonce: 1
        });
        vm.startPrank(spoke.SYSTEM_RELAYER());
        spoke.relayL1Message(fromAlice);
        spoke.relayL1Message(fromAnotherDomain);
        vm.stopPrank();
        assertTrue(spoke.failedL1Messages(MessageLib.hashMessage(fromAlice)));
        assertTrue(spoke.failedL1Messages(MessageLib.hashMessage(fromAnotherDomain)));
        assertFalse(spoke.allowlistEnforced(SENDERS));
        assertEq(spoke.nextAllowlistNonce(), 0);
    }

    function test_malformedAllowlistUpdateFromTheHubChangesNothing() public {
        MessageLib.Message memory message = MessageLib.Message({
            sourceChainId: uint64(block.chainid),
            destinationChainId: CHAIN_ID,
            from: address(hub),
            to: address(spoke),
            data: abi.encode(MessageLib.ALLOWLIST_UPDATE_TAG, uint256(0x40), uint256(0), uint256(2)),
            nonce: 0
        });
        vm.prank(spoke.SYSTEM_RELAYER());
        spoke.relayL1Message(message);
        assertTrue(spoke.failedL1Messages(MessageLib.hashMessage(message)));
        assertEq(spoke.nextAllowlistNonce(), 0);
        (uint32 heldId,) = spoke.encryptionKeys(0);
        assertEq(heldId, 0);
    }

    function test_failedAllowlistUpdateIsRetryable() public {
        MessageLib.Message memory message = _send(_update(SENDERS, true, _accounts(alice), _accounts()));
        vm.prank(spoke.SYSTEM_RELAYER());
        spoke.relayL1Message{gas: 100_000}(message);
        assertTrue(spoke.failedL1Messages(MessageLib.hashMessage(message)));
        assertFalse(spoke.allowlistEnforced(SENDERS));

        vm.prank(stranger);
        spoke.retryL1Message(message);
        assertTrue(spoke.isAllowed(SENDERS, alice));
        assertFalse(spoke.isAllowed(SENDERS, stranger));
    }

    function test_staleAllowlistUpdateCannotBeRetried() public {
        MessageLib.Message memory add = _send(_update(SENDERS, true, _accounts(alice), _accounts()));
        MessageLib.Message memory remove = _send(_update(SENDERS, true, _accounts(), _accounts(alice)));

        vm.prank(spoke.SYSTEM_RELAYER());
        spoke.relayL1Message{gas: 100_000}(add);
        assertTrue(spoke.failedL1Messages(MessageLib.hashMessage(add)));
        _deliver(remove);
        assertEq(spoke.nextAllowlistNonce(), 2);

        // Retrying the older update would put alice back on the list.
        vm.expectRevert(
            abi.encodeWithSelector(
                IDomainSpoke.WrappedError.selector,
                address(spoke),
                IDomainMessageReceiver.onDomainMessage.selector,
                abi.encodeWithSelector(IDomainAccessControl.StaleAllowlistUpdate.selector, 2),
                abi.encodeWithSelector(IDomainSpoke.RetryFailed.selector)
            )
        );
        spoke.retryL1Message(add);
        assertFalse(spoke.allowlists(SENDERS, alice));
    }

    /// @dev The execution client reads these words directly from state. The slots are the
    /// vector its tests pin.
    function test_allowlistStorageSlots() public {
        bytes32 senders = 0x5eff886ea0ce6ca488a3d6e336d6c0f75f46d19b42c06ce5ee98e42c96d256c7;
        bytes32 deployers = 0xad67d757c34507f157cacfa2e3153e9f260a2244f30428821be7be64587ac55f;
        bytes32 sendersEnforced = 0xec8156718a8372b1db44bb411437d0870f3e3790d4a08526d024ce1b0b668f6b;
        bytes32 deployersEnforced = 0x92e85d02570a8092d09a6e3a57665bc3815a2699a4074001bf1ccabf660f5a36;
        assertEq(senders, keccak256(abi.encode(uint256(0), uint256(8))));
        assertEq(deployers, keccak256(abi.encode(uint256(1), uint256(8))));
        assertEq(sendersEnforced, keccak256(abi.encode(uint256(0), uint256(9))));
        assertEq(deployersEnforced, keccak256(abi.encode(uint256(1), uint256(9))));

        _apply(SENDERS, true, _accounts(alice), _accounts());
        assertEq(vm.load(address(spoke), keccak256(abi.encode(alice, senders))), bytes32(uint256(1)));
        assertEq(vm.load(address(spoke), sendersEnforced), bytes32(uint256(1)));
        assertEq(vm.load(address(spoke), keccak256(abi.encode(bob, deployers))), bytes32(0));
        assertEq(vm.load(address(spoke), deployersEnforced), bytes32(0));

        _apply(DEPLOYERS, true, _accounts(bob), _accounts());
        assertEq(vm.load(address(spoke), keccak256(abi.encode(bob, deployers))), bytes32(uint256(1)));
        assertEq(vm.load(address(spoke), deployersEnforced), bytes32(uint256(1)));
    }
}
