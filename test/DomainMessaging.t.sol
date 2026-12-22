// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.24;

import {IDomainHub, IDomainSpoke, DOMAIN_SPOKE} from "../src/interfaces/IDomain.sol";
import {IDomainAccessControl} from "../src/interfaces/IDomainAccessControl.sol";
import {IDomainMessageReceiver} from "../src/interfaces/IDomainMessageReceiver.sol";
import {MessageLib} from "../src/libraries/MessageLib.sol";
import {EncryptionConfig, EncryptionScheme} from "../src/libraries/EncryptionConfig.sol";
import {DomainHub} from "../src/DomainHub.sol";
import {DomainSpoke} from "../src/DomainSpoke.sol";
import {IDomainEncryption, DOMAIN_ENCRYPTION_PRECOMPILE} from "../src/interfaces/IDomainEncryption.sol";
import {MockDomainEncryption} from "./mocks/MockDomainEncryption.sol";
import {DomainTestBase} from "./helpers/DomainTestBase.sol";

/// @notice Exercises the messaging layer directly: the hub (L1) and spoke (domain). The test
/// contract is the fee recipient. Checkpoint attestation is covered by DomainCheckpoint.t.sol.
/// forge-config: default.isolate = false
contract DomainMessagingTest is DomainTestBase {
    uint64 internal CHAIN_ID;
    uint64 internal feeChainId;
    uint64 internal otherChainId;

    // Validator private keys of the registered set.
    uint256 internal constant K1 = 0xA11CE;
    uint256 internal constant K2 = 0xB0B;
    uint256 internal constant K3 = 0xC0DE;

    bytes internal constant ENCRYPTION_PUB_KEY = hex"7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13";

    DomainHub internal hub;
    DomainSpoke internal spoke;
    MockDomainEncryption internal precompile;

    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");
    address internal stranger = makeAddr("stranger");
    address internal feeRecipient = makeAddr("feeRecipient");

    function setUp() public {
        hub = _deployHub(address(this));
        CHAIN_ID = _registerDomain(hub, "primary", _keys(K1, K2, K3), 2);
        feeChainId = hub.deriveChainId(address(this), "fee");
        otherChainId = hub.deriveChainId(address(this), "other");
        spoke = new DomainSpoke(CHAIN_ID, block.chainid, address(hub));
        precompile = _deployEncryptionPrecompile();
        vm.deal(alice, 100 ether);
    }

    function _validators() internal pure returns (address[] memory) {
        return _addresses(_keys(K1, K2, K3));
    }

    function _register(bytes32 salt, address recipient, bytes memory encryptionPubKey, uint64 interval) internal {
        hub.registerDomain(
            salt, _validators(), 2, recipient, _hpkeX25519(encryptionPubKey), interval, MAX_UNATTESTED_PERIODS
        );
    }

    function _registerMlKem768(bytes32 salt) internal returns (uint64 chainId) {
        chainId = hub.deriveChainId(address(this), salt);
        hub.registerDomain(salt, _validators(), 2, feeRecipient, _mlKem768Config(chainId), 1, MAX_UNATTESTED_PERIODS);
    }

    // ---------------------------------------------------------------------
    // Registration
    // ---------------------------------------------------------------------

    function test_register_rejectsOversizedL1ChainId() public {
        vm.chainId(1 << 51);
        vm.expectRevert(abi.encodeWithSelector(IDomainHub.UnsupportedL1ChainId.selector, uint256(1 << 51)));
        _register("primary", feeRecipient, ENCRYPTION_PUB_KEY, 1);
    }

    function testFuzz_deriveChainId(address creator, bytes32 salt, uint256 l1Id) public {
        l1Id = bound(l1Id, 0, (1 << 51) - 1);
        vm.chainId(l1Id);
        uint64 id = hub.deriveChainId(creator, salt);
        uint256 hash = uint256(keccak256(abi.encode("mps-ID", l1Id, address(hub), creator, salt)));
        assertEq(id >> 48, 8);
        assertEq(uint48(id), uint48(hash));
    }

    function test_register_sameSaltFromAnotherCreator() public {
        uint64 predicted = hub.deriveChainId(stranger, "primary");
        vm.prank(stranger);
        uint64 registered = hub.registerDomain(
            "primary", _validators(), 2, feeRecipient, _hpkeX25519(ENCRYPTION_PUB_KEY), 1, MAX_UNATTESTED_PERIODS
        );
        assertEq(registered, predicted);
        assertTrue(hub.isDomainRegistered(registered));
        assertTrue(registered != CHAIN_ID);
    }

    function test_register_rejectsDuplicate() public {
        vm.expectRevert(IDomainHub.DomainAlreadyRegistered.selector);
        _register("primary", feeRecipient, ENCRYPTION_PUB_KEY, 1);
    }

    function test_register_rejectsZeroQuorum() public {
        vm.expectRevert(IDomainHub.ZeroQuorum.selector);
        hub.registerDomain(
            "fee", _validators(), 0, feeRecipient, _hpkeX25519(ENCRYPTION_PUB_KEY), 1, MAX_UNATTESTED_PERIODS
        );
    }

    function test_register_rejectsQuorumAboveValidatorCount() public {
        vm.expectRevert(IDomainHub.QuorumExceedsValidators.selector);
        hub.registerDomain(
            "fee", _validators(), 4, feeRecipient, _hpkeX25519(ENCRYPTION_PUB_KEY), 1, MAX_UNATTESTED_PERIODS
        );
    }

    function test_register_rejectsQuorumNotMajority() public {
        // 1 of 3.
        vm.expectRevert(IDomainHub.QuorumNotMajority.selector);
        hub.registerDomain(
            "fee", _validators(), 1, feeRecipient, _hpkeX25519(ENCRYPTION_PUB_KEY), 1, MAX_UNATTESTED_PERIODS
        );
        // Exactly half is not a majority: two halves could each attest.
        address[] memory four = new address[](4);
        for (uint256 i = 0; i < 4; i++) {
            four[i] = vm.addr(i + 1);
        }
        vm.expectRevert(IDomainHub.QuorumNotMajority.selector);
        hub.registerDomain("fee", four, 2, feeRecipient, _hpkeX25519(ENCRYPTION_PUB_KEY), 1, MAX_UNATTESTED_PERIODS);
        hub.registerDomain("fee", four, 3, feeRecipient, _hpkeX25519(ENCRYPTION_PUB_KEY), 1, MAX_UNATTESTED_PERIODS);
        assertEq(hub.quorums(feeChainId), 3);
    }

    function test_register_rejectsZeroValidator() public {
        address[] memory validators = new address[](1);
        validators[0] = address(0);
        vm.expectRevert(IDomainHub.ZeroValidator.selector);
        hub.registerDomain(
            "fee", validators, 1, feeRecipient, _hpkeX25519(ENCRYPTION_PUB_KEY), 1, MAX_UNATTESTED_PERIODS
        );
    }

    function test_register_rejectsDuplicateValidator() public {
        address[] memory validators = new address[](2);
        validators[0] = vm.addr(K1);
        validators[1] = vm.addr(K1);
        vm.expectRevert(abi.encodeWithSelector(IDomainHub.DuplicateValidator.selector, vm.addr(K1)));
        hub.registerDomain(
            "fee", validators, 2, feeRecipient, _hpkeX25519(ENCRYPTION_PUB_KEY), 1, MAX_UNATTESTED_PERIODS
        );
    }

    function test_register_rejectsZeroFeeRecipient() public {
        vm.expectRevert(IDomainHub.ZeroFeeRecipient.selector);
        _register("fee", address(0), ENCRYPTION_PUB_KEY, 1);
    }

    function test_register_rejectsZeroCheckpointInterval() public {
        vm.expectRevert(IDomainHub.ZeroCheckpointInterval.selector);
        _register("fee", feeRecipient, ENCRYPTION_PUB_KEY, 0);
    }

    function test_register_rejectsPeriodLimitOutOfRange() public {
        vm.expectRevert(abi.encodeWithSelector(IDomainHub.InvalidMaxUnattestedPeriods.selector, uint8(50)));
        hub.registerDomain("fee", _validators(), 2, feeRecipient, _hpkeX25519(ENCRYPTION_PUB_KEY), 1, 0);
        vm.expectRevert(abi.encodeWithSelector(IDomainHub.InvalidMaxUnattestedPeriods.selector, uint8(50)));
        hub.registerDomain("fee", _validators(), 2, feeRecipient, _hpkeX25519(ENCRYPTION_PUB_KEY), 1, 51);
    }

    function test_register_rejectsMalformedEncryptionPubKey() public {
        vm.expectRevert(IDomainHub.InvalidEncryptionPubKey.selector);
        _register("fee", feeRecipient, hex"c0ffee", 1);

        vm.expectRevert(IDomainHub.InvalidEncryptionPubKey.selector);
        _register("fee", feeRecipient, bytes.concat(ENCRYPTION_PUB_KEY, hex"00"), 1);

        vm.expectRevert(IDomainHub.InvalidEncryptionPubKey.selector);
        _register("fee", feeRecipient, "", 1);

        vm.expectRevert(IDomainHub.InvalidEncryptionPubKey.selector);
        _register("fee", feeRecipient, new bytes(32), 1);

        vm.expectRevert(IDomainHub.InvalidEncryptionPubKey.selector);
        _register("fee", feeRecipient, _mlKem768Config(feeChainId).publicKey, 1);
    }

    function test_register_rejectsAnMlKem768KeyOfAnotherLength() public {
        bytes[4] memory keys = [bytes(""), ENCRYPTION_PUB_KEY, new bytes(1183), new bytes(1185)];
        for (uint256 i = 0; i < keys.length; i++) {
            EncryptionConfig memory config =
                EncryptionConfig(EncryptionScheme.HPKE_ML_KEM_768_HKDF_SHA256_AES_128_GCM, keys[i]);
            vm.expectRevert(IDomainHub.InvalidEncryptionPubKey.selector);
            hub.registerDomain("fee", _validators(), 2, feeRecipient, config, 1, MAX_UNATTESTED_PERIODS);
        }
    }

    function test_register_acceptsAnMlKem768Config() public {
        EncryptionConfig memory config = _mlKem768Config(feeChainId);
        vm.expectEmit(true, false, false, true, address(hub));
        emit IDomainHub.EncryptionConfigRegistered(feeChainId, KEY_ID, config);
        assertEq(_registerMlKem768("fee"), feeChainId);

        (uint32 keyId, EncryptionConfig memory active) = hub.activeEncryptionConfig(feeChainId);
        assertEq(keyId, KEY_ID);
        assertEq(uint8(active.scheme), uint8(EncryptionScheme.HPKE_ML_KEM_768_HKDF_SHA256_AES_128_GCM));
        assertEq(active.publicKey, config.publicKey);
    }

    function test_register_rejectsAnUnknownEncryptionScheme() public {
        EncryptionConfig memory config = _hpkeX25519(ENCRYPTION_PUB_KEY);
        bytes memory registration = abi.encodeCall(
            hub.registerDomain, ("fee", _validators(), 2, feeRecipient, config, 1, MAX_UNATTESTED_PERIODS)
        );
        // The config's scheme is the first word of the tuple the fifth argument points to.
        uint256 scheme = 4 + uint256(bytes32(_slice(registration, 4 + 4 * 32)));
        assertEq(bytes32(_slice(registration, scheme)), bytes32(0));
        registration[scheme + 31] = 0x02;
        (bool registered,) = address(hub).call(registration);
        assertFalse(registered);
        assertFalse(hub.isDomainRegistered(feeChainId));

        registration[scheme + 31] = 0x00;
        (registered,) = address(hub).call(registration);
        assertTrue(registered);
    }

    function _slice(bytes memory data, uint256 offset) internal pure returns (bytes32 word) {
        assembly ("memory-safe") {
            word := mload(add(add(data, 32), offset))
        }
    }

    function test_register_storesConfig() public {
        uint64 strangerChainId = hub.deriveChainId(stranger, "fee");
        vm.expectEmit(true, true, false, true, address(hub));
        emit IDomainHub.DomainRegistered(strangerChainId, feeRecipient, 25);
        vm.expectEmit(true, false, false, true, address(hub));
        emit IDomainHub.EncryptionConfigRegistered(strangerChainId, KEY_ID, _hpkeX25519(ENCRYPTION_PUB_KEY));
        vm.prank(stranger); // registration is permissionless; the caller gets no role
        _register("fee", feeRecipient, ENCRYPTION_PUB_KEY, 25);

        assertTrue(hub.isDomainRegistered(strangerChainId));
        assertFalse(hub.isDomainRegistered(5555));
        assertEq(hub.feeRecipients(strangerChainId), feeRecipient);
        assertEq(hub.checkpointIntervals(strangerChainId), 25);
        assertEq(hub.maxUnattestedPeriods(strangerChainId), MAX_UNATTESTED_PERIODS);
        assertEq(hub.quorums(strangerChainId), 2);
        assertEq(hub.encryptionConfigs(strangerChainId, KEY_ID).publicKey, ENCRYPTION_PUB_KEY);
        assertEq(hub.getValidators(strangerChainId), _validators());
    }

    function test_register_publishesEncryptionConfig() public {
        (uint32 keyId, EncryptionConfig memory config) = hub.activeEncryptionConfig(feeChainId);
        assertEq(keyId, 0);
        assertEq(config.publicKey, "");

        vm.expectEmit(true, false, false, true, address(hub));
        emit IDomainHub.EncryptionConfigRegistered(feeChainId, KEY_ID, _hpkeX25519(ENCRYPTION_PUB_KEY));
        _register("fee", feeRecipient, ENCRYPTION_PUB_KEY, 1);

        // Senders read the active config from the hub to seal domain transactions to it.
        (keyId, config) = hub.activeEncryptionConfig(feeChainId);
        assertEq(keyId, hub.FIRST_KEY_ID());
        assertEq(uint8(config.scheme), uint8(EncryptionScheme.HPKE_X25519_HKDF_SHA256_AES_128_GCM));
        assertEq(config.publicKey, ENCRYPTION_PUB_KEY);
        assertEq(hub.encryptionConfigs(feeChainId, keyId).publicKey, ENCRYPTION_PUB_KEY);
        assertEq(hub.encryptionConfigs(feeChainId, keyId + 1).publicKey, "");
    }

    // ---------------------------------------------------------------------
    // L1 -> domain
    // ---------------------------------------------------------------------

    function test_sendL1Message_rejectsUnregisteredDomain() public {
        vm.expectRevert(abi.encodeWithSelector(IDomainHub.DomainNotRegistered.selector, uint64(9999)));
        hub.sendL1Message(9999, bob, hex"01");
    }

    function test_sendL1Message_recordsHashAndEmitsPreimage() public {
        bytes memory data = MessageLib.encodeTransfer(bob, address(0x1234), 100 ether);
        bytes32 expectedHash = MessageLib.hashMessage(
            MessageLib.Message({
                sourceChainId: uint64(block.chainid),
                destinationChainId: CHAIN_ID,
                from: alice,
                to: bob,
                data: data,
                nonce: 0
            })
        );

        vm.expectEmit(address(hub));
        emit IDomainHub.L1MessageRecorded(
            CHAIN_ID, uint64(block.chainid), alice, bob, data, 0, DELIVERY_FEE, expectedHash
        );
        vm.prank(alice);
        hub.sendL1Message{value: DELIVERY_FEE}(CHAIN_ID, bob, data);

        assertEq(hub.l1MessageCounts(CHAIN_ID), 1);
    }

    function test_sendL1Message_noncesArePerDomain() public {
        _register("fee", feeRecipient, ENCRYPTION_PUB_KEY, 1);

        // Each domain assigns its own gapless nonce sequence, checked via the emitted
        // preimages.
        vm.expectEmit(address(hub));
        emit IDomainHub.L1MessageRecorded(
            CHAIN_ID,
            uint64(block.chainid),
            alice,
            bob,
            hex"01",
            0,
            DELIVERY_FEE,
            MessageLib.hashMessage(
                MessageLib.Message({
                    sourceChainId: uint64(block.chainid),
                    destinationChainId: CHAIN_ID,
                    from: alice,
                    to: bob,
                    data: hex"01",
                    nonce: 0
                })
            )
        );
        vm.prank(alice);
        hub.sendL1Message{value: DELIVERY_FEE}(CHAIN_ID, bob, hex"01");

        vm.expectEmit(address(hub));
        emit IDomainHub.L1MessageRecorded(
            feeChainId,
            uint64(block.chainid),
            alice,
            bob,
            hex"01",
            0,
            DELIVERY_FEE,
            MessageLib.hashMessage(
                MessageLib.Message({
                    sourceChainId: uint64(block.chainid),
                    destinationChainId: feeChainId,
                    from: alice,
                    to: bob,
                    data: hex"01",
                    nonce: 0
                })
            )
        );
        vm.prank(alice);
        hub.sendL1Message{value: DELIVERY_FEE}(feeChainId, bob, hex"01");

        vm.expectEmit(address(hub));
        emit IDomainHub.L1MessageRecorded(
            CHAIN_ID,
            uint64(block.chainid),
            alice,
            bob,
            hex"01",
            1,
            DELIVERY_FEE,
            MessageLib.hashMessage(
                MessageLib.Message({
                    sourceChainId: uint64(block.chainid),
                    destinationChainId: CHAIN_ID,
                    from: alice,
                    to: bob,
                    data: hex"01",
                    nonce: 1
                })
            )
        );
        vm.prank(alice);
        hub.sendL1Message{value: DELIVERY_FEE}(CHAIN_ID, bob, hex"01");

        assertEq(hub.l1MessageCounts(CHAIN_ID), 2);
        assertEq(hub.l1MessageCounts(feeChainId), 1);
    }

    function test_sendL1Message_holdsFeeAndRecordsIt() public {
        _register("fee", feeRecipient, ENCRYPTION_PUB_KEY, 1);

        vm.expectEmit(address(hub));
        emit IDomainHub.L1MessageRecorded(
            feeChainId,
            uint64(block.chainid),
            alice,
            bob,
            hex"01",
            0,
            0.05 ether,
            MessageLib.hashMessage(
                MessageLib.Message({
                    sourceChainId: uint64(block.chainid),
                    destinationChainId: feeChainId,
                    from: alice,
                    to: bob,
                    data: hex"01",
                    nonce: 0
                })
            )
        );
        vm.prank(alice);
        hub.sendL1Message{value: 0.05 ether}(feeChainId, bob, hex"01");

        assertEq(hub.accruedFees(feeChainId), 0.05 ether);
        assertEq(address(hub).balance, 0.05 ether);
        assertEq(feeRecipient.balance, 0);
    }

    /// @dev Expects the hub to record `data` as its own message to CHAIN_ID's spoke.
    function _expectHubMessage(bytes memory data, uint256 nonce) internal {
        MessageLib.Message memory message = MessageLib.Message({
            sourceChainId: uint64(block.chainid),
            destinationChainId: CHAIN_ID,
            from: address(hub),
            to: DOMAIN_SPOKE,
            data: data,
            nonce: nonce
        });
        vm.expectEmit(address(hub));
        emit IDomainHub.L1MessageRecorded(
            CHAIN_ID,
            uint64(block.chainid),
            address(hub),
            DOMAIN_SPOKE,
            data,
            nonce,
            DELIVERY_FEE,
            MessageLib.hashMessage(message)
        );
    }

    function test_sendEncryptionConfig_recordsAHubMessageToTheSpoke() public {
        _registerDomain(hub, "other", K1);
        _expectHubMessage(MessageLib.encodeEncryptionConfig(otherChainId, KEY_ID, _encryptionConfig(otherChainId)), 0);
        vm.deal(stranger, 1 ether);
        vm.prank(stranger); // anyone may push a config, paying its delivery
        hub.sendEncryptionConfig{value: DELIVERY_FEE}(CHAIN_ID, otherChainId);
        assertEq(hub.l1MessageCounts(CHAIN_ID), 1);
        assertEq(hub.accruedFees(CHAIN_ID), DELIVERY_FEE);
    }

    function test_sendEncryptionConfig_sendsTheActiveConfig() public {
        _registerDomain(hub, "other", K1);
        // No config is stored under this key ID, so the hub sends an empty one for it.
        _setActiveKeyId(hub, otherChainId, 0x100);
        _expectHubMessage(MessageLib.encodeEncryptionConfig(otherChainId, 0x100, _hpkeX25519("")), 0);
        vm.deal(stranger, 1 ether);
        vm.prank(stranger);
        hub.sendEncryptionConfig{value: DELIVERY_FEE}(CHAIN_ID, otherChainId);
    }

    function test_sendEncryptionConfig_rejectsUnregisteredDomainsAndLowFee() public {
        _registerDomain(hub, "other", K1);
        vm.expectRevert(abi.encodeWithSelector(IDomainHub.DomainNotRegistered.selector, uint64(9999)));
        hub.sendEncryptionConfig{value: DELIVERY_FEE}(9999, otherChainId);
        vm.expectRevert(abi.encodeWithSelector(IDomainHub.DomainNotRegistered.selector, uint64(9999)));
        hub.sendEncryptionConfig{value: DELIVERY_FEE}(CHAIN_ID, 9999);
        // A 32-byte key is one word of a 192-byte payload.
        uint256 minimum = hub.minDeliveryFee(192) + hub.ENCRYPTION_CONFIG_GAS_PER_KEY_WORD() * hub.DOMAIN_GAS_PRICE();
        vm.expectRevert(abi.encodeWithSelector(IDomainHub.DeliveryFeeTooLow.selector, minimum));
        hub.sendEncryptionConfig{value: minimum - 1}(CHAIN_ID, otherChainId);
        assertEq(hub.l1MessageCounts(CHAIN_ID), 0);
        hub.sendEncryptionConfig{value: minimum}(CHAIN_ID, otherChainId);
        assertEq(hub.l1MessageCounts(CHAIN_ID), 1);
    }

    function test_sendEncryptionConfig_chargesForEachWordOfAnMlKem768Key() public {
        uint64 mlKemChainId = _registerMlKem768("ml-kem");
        // A 1184-byte key is 37 words of a 1344-byte payload.
        uint256 minimum =
            hub.minDeliveryFee(1344) + 37 * hub.ENCRYPTION_CONFIG_GAS_PER_KEY_WORD() * hub.DOMAIN_GAS_PRICE();
        vm.expectRevert(abi.encodeWithSelector(IDomainHub.DeliveryFeeTooLow.selector, minimum));
        hub.sendEncryptionConfig{value: minimum - 1}(CHAIN_ID, mlKemChainId);
        hub.sendEncryptionConfig{value: minimum}(CHAIN_ID, mlKemChainId);
        assertEq(hub.l1MessageCounts(CHAIN_ID), 1);
    }

    function test_sendL1Message_doesNotDependOnFeeRecipient() public {
        _register("fee", address(new RejectingFeeRecipient()), ENCRYPTION_PUB_KEY, 1);

        vm.prank(alice);
        hub.sendL1Message{value: DELIVERY_FEE}(feeChainId, bob, hex"01");
        assertEq(hub.l1MessageCounts(feeChainId), 1);
        assertEq(hub.accruedFees(feeChainId), DELIVERY_FEE);
    }

    function test_sendL1Message_rejectsFeeBelowMinimum() public {
        bytes memory data = new bytes(300);
        uint256 minimum = hub.minDeliveryFee(data.length);
        assertEq(minimum, (200_000 + 48 * 300) * hub.DOMAIN_GAS_PRICE());

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IDomainHub.DeliveryFeeTooLow.selector, minimum));
        hub.sendL1Message{value: minimum - 1}(CHAIN_ID, bob, data);
        assertEq(hub.l1MessageCounts(CHAIN_ID), 0);

        vm.prank(alice);
        hub.sendL1Message{value: minimum}(CHAIN_ID, bob, data);
        assertEq(hub.l1MessageCounts(CHAIN_ID), 1);
    }

    // ---------------------------------------------------------------------
    // Spoke deployment
    // ---------------------------------------------------------------------

    function test_spokeConstructorRejectsInvalidBindings() public {
        vm.expectRevert(DomainSpoke.ZeroHub.selector);
        new DomainSpoke(CHAIN_ID, block.chainid, address(0));
        vm.expectRevert(DomainSpoke.DomainIsL1.selector);
        new DomainSpoke(uint64(block.chainid), block.chainid, address(hub));
        vm.expectRevert(DomainSpoke.L1ChainIdTooLarge.selector);
        new DomainSpoke(CHAIN_ID, uint256(type(uint64).max) + 1, address(hub));
    }

    // ---------------------------------------------------------------------
    // Protocol delivery of L1 messages
    // ---------------------------------------------------------------------

    /// @dev The execution client builds this call itself, so its selector and layout are part of
    /// the protocol: the selector, then the ABI encoding of the envelope `retryL1Message` takes.
    function test_relayL1Message_systemTransactionEncoding() public view {
        assertEq(IDomainSpoke.relayL1Message.selector, bytes4(0x085c18b5));
        assertEq(
            abi.encodeCall(
                IDomainSpoke.relayL1Message,
                (MessageLib.Message({
                        sourceChainId: 1, destinationChainId: 2, from: alice, to: bob, data: hex"01", nonce: 7
                    }))
            ),
            abi.encodePacked(
                bytes4(0x085c18b5),
                uint256(0x20), // offset of the envelope
                abi.encode(uint64(1), uint64(2), alice, bob),
                uint256(0xc0), // offset of `data` within the envelope
                uint256(7), // nonce
                uint256(1), // length of `data`
                bytes32(hex"01") // `data`, padded to a word
            )
        );
    }

    function test_relayL1Message_onlySystemRelayer() public {
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(IDomainAccessControl.Unauthorized.selector, stranger));
        spoke.relayL1Message(
            MessageLib.Message({
                sourceChainId: uint64(block.chainid),
                destinationChainId: CHAIN_ID,
                from: alice,
                to: bob,
                data: hex"01",
                nonce: 0
            })
        );
    }

    function test_relayL1Message_deliversInOrder() public {
        RecordingReceiver receiver = new RecordingReceiver();

        vm.startPrank(spoke.SYSTEM_RELAYER());
        spoke.relayL1Message(
            MessageLib.Message({
                sourceChainId: uint64(block.chainid),
                destinationChainId: CHAIN_ID,
                from: alice,
                to: address(receiver),
                data: hex"01",
                nonce: 0
            })
        );
        spoke.relayL1Message(
            MessageLib.Message({
                sourceChainId: uint64(block.chainid),
                destinationChainId: CHAIN_ID,
                from: bob,
                to: address(receiver),
                data: hex"02",
                nonce: 1
            })
        );
        vm.stopPrank();

        assertEq(spoke.nextL1Nonce(), 2);
        assertEq(receiver.callCount(), 2);
        assertEq(receiver.lastSource(), block.chainid);
        assertEq(receiver.lastFrom(), bob);
        assertEq(receiver.lastData(), hex"02");
    }

    function test_relayL1Message_rejectsReplayedOrRegressedNonce() public {
        vm.startPrank(spoke.SYSTEM_RELAYER());
        spoke.relayL1Message(
            MessageLib.Message({
                sourceChainId: uint64(block.chainid),
                destinationChainId: CHAIN_ID,
                from: alice,
                to: bob,
                data: hex"01",
                nonce: 3
            })
        );

        // Nonces are strictly increasing: a delivered nonce cannot be replayed and no earlier
        // nonce can be delivered afterwards.
        vm.expectRevert(abi.encodeWithSelector(IDomainSpoke.OutOfOrderNonce.selector, 4));
        spoke.relayL1Message(
            MessageLib.Message({
                sourceChainId: uint64(block.chainid),
                destinationChainId: CHAIN_ID,
                from: alice,
                to: bob,
                data: hex"01",
                nonce: 3
            })
        );
        vm.expectRevert(abi.encodeWithSelector(IDomainSpoke.OutOfOrderNonce.selector, 4));
        spoke.relayL1Message(
            MessageLib.Message({
                sourceChainId: uint64(block.chainid),
                destinationChainId: CHAIN_ID,
                from: alice,
                to: bob,
                data: hex"02",
                nonce: 1
            })
        );
        vm.stopPrank();
    }

    function test_relayL1Message_marksFailedAndAdvancesQueue() public {
        RecordingReceiver receiver = new RecordingReceiver();
        receiver.setRejecting(true);
        MessageLib.Message memory message = MessageLib.Message({
            sourceChainId: uint64(block.chainid),
            destinationChainId: CHAIN_ID,
            from: alice,
            to: address(receiver),
            data: hex"01",
            nonce: 0
        });
        bytes32 messageHash = MessageLib.hashMessage(message);

        vm.expectEmit(address(spoke));
        emit IDomainSpoke.L1MessageRelayed(messageHash, uint64(block.chainid), alice, address(receiver), 0, false);
        vm.prank(spoke.SYSTEM_RELAYER());
        spoke.relayL1Message(
            MessageLib.Message({
                sourceChainId: uint64(block.chainid),
                destinationChainId: CHAIN_ID,
                from: alice,
                to: address(receiver),
                data: hex"01",
                nonce: 0
            })
        );

        // The failure is recorded and the queue moved past it.
        assertTrue(spoke.failedL1Messages(messageHash));
        assertEq(receiver.callCount(), 0);
        assertEq(spoke.nextL1Nonce(), 1);

        // Retry fails while the target still rejects; the failed mark is retained.
        vm.expectRevert(
            abi.encodeWithSelector(
                IDomainSpoke.WrappedError.selector,
                address(receiver),
                IDomainMessageReceiver.onDomainMessage.selector,
                abi.encodeWithSignature("Error(string)", "RecordingReceiver: rejecting"),
                abi.encodeWithSelector(IDomainSpoke.RetryFailed.selector)
            )
        );
        spoke.retryL1Message(message);
        assertTrue(spoke.failedL1Messages(messageHash));

        // A retry naming another destination domain is a different message.
        vm.expectRevert(IDomainSpoke.NotFailedMessage.selector);
        spoke.retryL1Message(
            MessageLib.Message({
                sourceChainId: uint64(block.chainid),
                destinationChainId: otherChainId,
                from: alice,
                to: address(receiver),
                data: hex"01",
                nonce: 0
            })
        );

        // Once the target accepts, anyone can re-execute the delivery.
        receiver.setRejecting(false);
        vm.expectEmit(address(spoke));
        emit IDomainSpoke.L1MessageRelayed(messageHash, uint64(block.chainid), alice, address(receiver), 0, true);
        vm.prank(stranger);
        spoke.retryL1Message(message);
        assertFalse(spoke.failedL1Messages(messageHash));
        assertEq(receiver.callCount(), 1);
        assertEq(receiver.lastSource(), block.chainid);
        assertEq(receiver.lastFrom(), alice);

        // A retried message cannot be replayed.
        vm.expectRevert(IDomainSpoke.NotFailedMessage.selector);
        spoke.retryL1Message(message);
    }

    function test_relayL1Message_gapSkipsUndeliverableNonce() public {
        RecordingReceiver receiver = new RecordingReceiver();

        // Nonce 1 is an undecryptable encrypted message: the client never delivers it, and
        // the delivery of nonce 2 consumes the gap.
        vm.startPrank(spoke.SYSTEM_RELAYER());
        spoke.relayL1Message(
            MessageLib.Message({
                sourceChainId: uint64(block.chainid),
                destinationChainId: CHAIN_ID,
                from: alice,
                to: address(receiver),
                data: hex"01",
                nonce: 0
            })
        );
        spoke.relayL1Message(
            MessageLib.Message({
                sourceChainId: uint64(block.chainid),
                destinationChainId: CHAIN_ID,
                from: bob,
                to: address(receiver),
                data: hex"02",
                nonce: 2
            })
        );
        vm.stopPrank();

        assertEq(spoke.nextL1Nonce(), 3);
        assertEq(receiver.callCount(), 2);

        // The skipped nonce is consumed for good: it cannot be delivered afterwards.
        vm.prank(spoke.SYSTEM_RELAYER());
        vm.expectRevert(abi.encodeWithSelector(IDomainSpoke.OutOfOrderNonce.selector, 3));
        spoke.relayL1Message(
            MessageLib.Message({
                sourceChainId: uint64(block.chainid),
                destinationChainId: CHAIN_ID,
                from: alice,
                to: address(receiver),
                data: hex"03",
                nonce: 1
            })
        );
    }

    function test_relayL1Message_forwardsAllButTheReserve() public {
        GasMeteringReceiver receiver = new GasMeteringReceiver();
        uint256 reserve = spoke.DELIVERY_GAS_RESERVE();

        // The target gets everything the system transaction's gas limit holds beyond the
        // spoke's own work and the reserve, whatever the limit is.
        for (uint256 i = 0; i < 2; i++) {
            uint256 limit = (i + 1) * 1_000_000;
            vm.prank(spoke.SYSTEM_RELAYER());
            spoke.relayL1Message{gas: limit}(
                MessageLib.Message({
                    sourceChainId: uint64(block.chainid),
                    destinationChainId: CHAIN_ID,
                    from: alice,
                    to: address(receiver),
                    data: hex"01",
                    nonce: i
                })
            );
            assertGt(receiver.lastGas(), limit - reserve - 100_000);
            assertLt(receiver.lastGas(), limit - reserve);
        }
    }

    function test_relayL1Message_reserveSurvivesLargePayloadAndReturnBomb() public {
        bytes memory data = new bytes(32_768);
        uint256 gas = hub.DELIVERY_BASE_GAS() + hub.DELIVERY_GAS_PER_BYTE() * data.length;
        address[2] memory targets = [address(new GasExhaustingReceiver()), address(new ReturnBombReceiver())];

        for (uint256 i = 0; i < targets.length; i++) {
            bytes32 messageHash = MessageLib.hashMessage(
                MessageLib.Message({
                    sourceChainId: uint64(block.chainid),
                    destinationChainId: CHAIN_ID,
                    from: alice,
                    to: targets[i],
                    data: data,
                    nonce: i
                })
            );
            vm.expectEmit(address(spoke));
            emit IDomainSpoke.L1MessageRelayed(messageHash, uint64(block.chainid), alice, targets[i], i, false);
            vm.prank(spoke.SYSTEM_RELAYER());
            spoke.relayL1Message{gas: gas}(
                MessageLib.Message({
                    sourceChainId: uint64(block.chainid),
                    destinationChainId: CHAIN_ID,
                    from: alice,
                    to: targets[i],
                    data: data,
                    nonce: i
                })
            );
            assertTrue(spoke.failedL1Messages(messageHash));
        }
        assertEq(spoke.nextL1Nonce(), 2);
    }

    function test_relayL1Message_revertsWhenTheFeeDoesNotCoverTheReserve() public {
        RecordingReceiver receiver = new RecordingReceiver();

        vm.prank(spoke.SYSTEM_RELAYER());
        vm.expectRevert(IDomainSpoke.InsufficientDeliveryGas.selector);
        spoke.relayL1Message{gas: 70_000}(
            MessageLib.Message({
                sourceChainId: uint64(block.chainid),
                destinationChainId: CHAIN_ID,
                from: alice,
                to: address(receiver),
                data: hex"01",
                nonce: 0
            })
        );
        assertEq(spoke.nextL1Nonce(), 0);
    }

    function _heldKeyId(uint64 chainId) internal view returns (uint32 keyId) {
        (keyId,) = spoke.encryptionConfigs(chainId);
    }

    /// @dev Delivers `data` to the spoke as the hub's own message under `nonce`.
    function _deliverFromHub(bytes memory data, uint256 nonce) internal returns (MessageLib.Message memory message) {
        message = MessageLib.Message({
            sourceChainId: uint64(block.chainid),
            destinationChainId: CHAIN_ID,
            from: address(hub),
            to: address(spoke),
            data: data,
            nonce: nonce
        });
        vm.prank(spoke.SYSTEM_RELAYER());
        spoke.relayL1Message(message);
    }

    function test_onDomainMessage_storesConfigsOnlyFromHubDeliveries() public {
        _registerDomain(hub, "other", K1);
        EncryptionConfig memory config = _encryptionConfig(otherChainId);
        bytes memory data = MessageLib.encodeEncryptionConfig(otherChainId, KEY_ID, config);

        // Not a delivery: a direct call, even from the hub's address.
        vm.prank(address(hub));
        vm.expectRevert(abi.encodeWithSelector(IDomainAccessControl.Unauthorized.selector, address(hub)));
        spoke.onDomainMessage(uint64(block.chainid), address(hub), data);

        // Deliveries not from the hub on the L1 fail and store nothing.
        MessageLib.Message memory wrongSender = MessageLib.Message({
            sourceChainId: uint64(block.chainid),
            destinationChainId: CHAIN_ID,
            from: alice,
            to: address(spoke),
            data: data,
            nonce: 0
        });
        MessageLib.Message memory wrongChain = MessageLib.Message({
            sourceChainId: otherChainId,
            destinationChainId: CHAIN_ID,
            from: address(hub),
            to: address(spoke),
            data: data,
            nonce: 1
        });
        vm.startPrank(spoke.SYSTEM_RELAYER());
        spoke.relayL1Message(wrongSender);
        spoke.relayL1Message(wrongChain);
        vm.stopPrank();
        assertEq(_heldKeyId(otherChainId), 0);
        assertTrue(spoke.failedL1Messages(MessageLib.hashMessage(wrongSender)));
        assertTrue(spoke.failedL1Messages(MessageLib.hashMessage(wrongChain)));

        // Retrying exposes the spoke's own callback errors wrapped under ERC-7751.
        vm.expectRevert(
            abi.encodeWithSelector(
                IDomainSpoke.WrappedError.selector,
                address(spoke),
                IDomainMessageReceiver.onDomainMessage.selector,
                abi.encodeWithSelector(IDomainSpoke.NotFromHub.selector),
                abi.encodeWithSelector(IDomainSpoke.RetryFailed.selector)
            )
        );
        spoke.retryL1Message(wrongSender);
        vm.expectRevert(
            abi.encodeWithSelector(
                IDomainSpoke.WrappedError.selector,
                address(spoke),
                IDomainMessageReceiver.onDomainMessage.selector,
                abi.encodeWithSelector(IDomainSpoke.NotFromHub.selector),
                abi.encodeWithSelector(IDomainSpoke.RetryFailed.selector)
            )
        );
        spoke.retryL1Message(wrongChain);

        // The hub's own message stores the config.
        vm.expectEmit(address(spoke));
        emit IDomainSpoke.EncryptionConfigSet(otherChainId, KEY_ID, config);
        _deliverFromHub(data, 2);
        (uint32 keyId, EncryptionConfig memory held) = spoke.encryptionConfigs(otherChainId);
        assertEq(keyId, KEY_ID);
        assertEq(uint8(held.scheme), uint8(config.scheme));
        assertEq(held.publicKey, config.publicKey);
        assertEq(spoke.nextL1Nonce(), 3);
    }

    /// @dev The encryption precompile reads these words directly from state: the key ID in the
    /// entry's first slot, the scheme in the second and the key as `bytes` in the third.
    function test_encryptionConfigStorageSlots() public {
        uint64 destination = 0x510000004eaf;
        uint256 slot = 0x7b4e93f8fe9bc472b1fac84156f4243b62a421ce301fbbe4cb12ff9ad4c799aa;
        assertEq(slot, uint256(keccak256(abi.encode(uint256(destination), uint256(7)))));

        _deliverFromHub(MessageLib.encodeEncryptionConfig(destination, 0x01020304, _hpkeX25519(ENCRYPTION_PUB_KEY)), 0);
        assertEq(uint256(vm.load(address(spoke), bytes32(slot))), 0x01020304);
        assertEq(
            uint256(vm.load(address(spoke), bytes32(slot + 1))),
            uint8(EncryptionScheme.HPKE_X25519_HKDF_SHA256_AES_128_GCM)
        );
        // A 32-byte key: twice its length plus one, and its bytes at the hash of that slot.
        assertEq(uint256(vm.load(address(spoke), bytes32(slot + 2))), 65);
        assertEq(vm.load(address(spoke), keccak256(abi.encode(slot + 2))), bytes32(ENCRYPTION_PUB_KEY));
    }

    function test_encryptionConfigStorageSlots_mlKem768() public {
        uint64 destination = 0x510000004eaf;
        uint256 slot = uint256(keccak256(abi.encode(uint256(destination), uint256(7))));
        EncryptionConfig memory config = _mlKem768Config(destination);

        _deliverFromHub(MessageLib.encodeEncryptionConfig(destination, KEY_ID, config), 0);
        assertEq(
            uint256(vm.load(address(spoke), bytes32(slot + 1))),
            uint8(EncryptionScheme.HPKE_ML_KEM_768_HKDF_SHA256_AES_128_GCM)
        );
        // A 1184-byte key: twice its length plus one, and its 37 words from the hash of that slot.
        assertEq(uint256(vm.load(address(spoke), bytes32(slot + 2))), 2369);
        uint256 first = uint256(keccak256(abi.encode(slot + 2)));
        bytes memory stored;
        for (uint256 i = 0; i < 37; i++) {
            stored = bytes.concat(stored, vm.load(address(spoke), bytes32(first + i)));
        }
        assertEq(stored, config.publicKey);
    }

    function test_onDomainMessage_rejectsAConfigOfAnUnknownScheme() public {
        MessageLib.Message memory message =
            _deliverFromHub(abi.encode(otherChainId, KEY_ID, uint8(2), ENCRYPTION_PUB_KEY), 0);
        assertTrue(spoke.failedL1Messages(MessageLib.hashMessage(message)));
        assertEq(_heldKeyId(otherChainId), 0);
    }

    function test_onDomainMessage_replacesTheHeldConfig() public {
        _deliverFromHub(MessageLib.encodeEncryptionConfig(otherChainId, 2, _encryptionConfig(otherChainId)), 0);
        // Whatever its key ID: the spoke does not order configs.
        _deliverFromHub(MessageLib.encodeEncryptionConfig(otherChainId, 1, _hpkeX25519(ENCRYPTION_PUB_KEY)), 1);
        (uint32 keyId, EncryptionConfig memory held) = spoke.encryptionConfigs(otherChainId);
        assertEq(keyId, 1);
        assertEq(held.publicKey, ENCRYPTION_PUB_KEY);
    }

    function test_failedEncryptionConfigDeliveryIsRetryable() public {
        _registerDomain(hub, "other", K1);
        MessageLib.Message memory message = MessageLib.Message({
            sourceChainId: uint64(block.chainid),
            destinationChainId: CHAIN_ID,
            from: address(hub),
            to: address(spoke),
            data: MessageLib.encodeEncryptionConfig(otherChainId, KEY_ID, _encryptionConfig(otherChainId)),
            nonce: 0
        });
        vm.prank(spoke.SYSTEM_RELAYER());
        spoke.relayL1Message{gas: 100_000}(message);
        assertTrue(spoke.failedL1Messages(MessageLib.hashMessage(message)));
        assertEq(_heldKeyId(otherChainId), 0);

        vm.prank(stranger);
        spoke.retryL1Message(message);
        assertEq(_heldKeyId(otherChainId), KEY_ID);
    }

    /// @dev Delivers `config` as `keyChainId`'s with the gas the hub's minimum fee for it buys.
    function _assertConfigDeliveryFits(uint64 keyChainId, EncryptionConfig memory config) internal {
        bytes memory data = MessageLib.encodeEncryptionConfig(keyChainId, KEY_ID, config);
        uint256 gasBought = hub.minDeliveryFee(data.length) / hub.DOMAIN_GAS_PRICE()
            + hub.ENCRYPTION_CONFIG_GAS_PER_KEY_WORD() * ((config.publicKey.length + 31) / 32);
        MessageLib.Message memory message = MessageLib.Message({
            sourceChainId: uint64(block.chainid),
            destinationChainId: CHAIN_ID,
            from: address(hub),
            to: address(spoke),
            data: data,
            nonce: 0
        });
        uint256 intrinsicGas = _intrinsicGas(abi.encodeCall(spoke.relayL1Message, (message)));
        vm.cool(address(spoke));
        vm.prank(spoke.SYSTEM_RELAYER());
        spoke.relayL1Message{gas: gasBought - intrinsicGas}(message);
        assertFalse(spoke.failedL1Messages(MessageLib.hashMessage(message)));
        assertEq(_heldKeyId(keyChainId), KEY_ID);
    }

    function test_encryptionConfigDeliveryFitsInTheGasItsFeeBuys() public {
        _assertConfigDeliveryFits(otherChainId, _encryptionConfig(otherChainId));
    }

    /// @dev A domain whose entry on the spoke spans two storage pages.
    function test_encryptionConfigDeliveryFitsAcrossStoragePages() public {
        uint64 spanning = 68;
        assertEq(uint256(keccak256(abi.encode(uint256(spanning), uint256(7)))) % 128, 127);
        _assertConfigDeliveryFits(spanning, _encryptionConfig(spanning));
    }

    /// @dev The same domain, whose 37 key words also span two storage pages.
    function test_mlKem768ConfigDeliveryFitsAcrossStoragePages() public {
        uint64 spanning = 68;
        uint256 entry = uint256(keccak256(abi.encode(uint256(spanning), uint256(7))));
        assertGt(uint256(keccak256(abi.encode(entry + 2))) % 128, 128 - 37);
        _assertConfigDeliveryFits(spanning, _mlKem768Config(spanning));
    }

    function test_retryL1Message_wrapsEmptyRevertAndOutOfGasUnderErc7751() public {
        EmptyRevertingReceiver emptyReverter = new EmptyRevertingReceiver();
        GasExhaustingReceiver oogReceiver = new GasExhaustingReceiver();
        MessageLib.Message memory emptyMsg = MessageLib.Message({
            sourceChainId: uint64(block.chainid),
            destinationChainId: CHAIN_ID,
            from: alice,
            to: address(emptyReverter),
            data: hex"01",
            nonce: 0
        });
        MessageLib.Message memory oogMsg = MessageLib.Message({
            sourceChainId: uint64(block.chainid),
            destinationChainId: CHAIN_ID,
            from: alice,
            to: address(oogReceiver),
            data: hex"02",
            nonce: 1
        });

        vm.startPrank(spoke.SYSTEM_RELAYER());
        spoke.relayL1Message(emptyMsg);
        spoke.relayL1Message{gas: 1_000_000}(oogMsg);
        vm.stopPrank();

        vm.expectRevert(
            abi.encodeWithSelector(
                IDomainSpoke.WrappedError.selector,
                address(emptyReverter),
                IDomainMessageReceiver.onDomainMessage.selector,
                bytes(""),
                abi.encodeWithSelector(IDomainSpoke.RetryFailed.selector)
            )
        );
        spoke.retryL1Message(emptyMsg);

        vm.expectRevert(
            abi.encodeWithSelector(
                IDomainSpoke.WrappedError.selector,
                address(oogReceiver),
                IDomainMessageReceiver.onDomainMessage.selector,
                bytes(""),
                abi.encodeWithSelector(IDomainSpoke.RetryFailed.selector)
            )
        );
        spoke.retryL1Message{gas: 1_000_000}(oogMsg);
    }

    function test_retryL1Message_rejectsUnknownMessage() public {
        vm.expectRevert(IDomainSpoke.NotFailedMessage.selector);
        spoke.retryL1Message(
            MessageLib.Message({
                sourceChainId: uint64(block.chainid),
                destinationChainId: CHAIN_ID,
                from: alice,
                to: bob,
                data: hex"01",
                nonce: 0
            })
        );
    }

    // ---------------------------------------------------------------------
    // Domain -> L1 or domain
    // ---------------------------------------------------------------------

    function test_sendDomainMessage_recordsIdByNonceAndEmitsPreimage() public {
        MessageLib.DomainMessage memory message = MessageLib.DomainMessage({
            sourceChainId: CHAIN_ID,
            destinationChainId: uint64(block.chainid),
            from: alice,
            to: bob,
            sourceNonce: 0,
            salt: TEST_SALT,
            data: hex"cafe"
        });
        bytes32 expectedHash = MessageLib.hashDomainMessage(message, block.chainid, address(hub));

        vm.expectEmit(address(spoke));
        emit IDomainSpoke.DomainMessageRecorded(expectedHash, abi.encode(message));
        vm.prank(alice);
        bytes32 messageId = spoke.sendDomainMessage(uint64(block.chainid), bob, hex"cafe");

        assertEq(messageId, expectedHash);
        assertEq(spoke.domainMessageCount(), 1);
        assertEq(spoke.domainMessageIds(0), expectedHash);
    }

    function test_domainMessageIds_storedByNonce() public {
        bytes[] memory salts = new bytes[](5);
        for (uint256 i = 0; i < 5; i++) {
            salts[i] = abi.encode(keccak256(abi.encode(i)));
        }
        vm.mockCalls(DOMAIN_ENCRYPTION_PRECOMPILE, abi.encodeCall(IDomainEncryption.salt, ()), salts);
        for (uint256 i = 0; i < 5; i++) {
            vm.prank(alice);
            spoke.sendDomainMessage(uint64(block.chainid), bob, abi.encodePacked(i));
        }
        assertEq(spoke.domainMessageCount(), 5);

        // Each id is the hash of its envelope, with a salt of its own, keyed by nonce; an
        // unrecorded nonce reads zero.
        bytes32[] memory ids = _batchLeaves(spoke, 0, 5);
        for (uint256 i = 0; i < 5; i++) {
            MessageLib.DomainMessage memory message = MessageLib.DomainMessage({
                sourceChainId: CHAIN_ID,
                destinationChainId: uint64(block.chainid),
                from: alice,
                to: bob,
                sourceNonce: i,
                salt: bytes32(salts[i]),
                data: abi.encodePacked(i)
            });
            assertEq(ids[i], MessageLib.hashDomainMessage(message, block.chainid, address(hub)));
        }
        assertEq(spoke.domainMessageIds(5), bytes32(0));
    }

    function test_sendDomainMessage_sealsDomainBoundMessagesThroughThePrecompile() public {
        _registerDomain(hub, "other", K1);
        _assertSealsTo(otherChainId, _encryptionConfig(otherChainId));
    }

    function test_sendDomainMessage_sealsToAnMlKem768Config() public {
        uint64 mlKemChainId = _registerMlKem768("ml-kem");
        _assertSealsTo(mlKemChainId, _mlKem768Config(mlKemChainId));
    }

    /// @dev Sends the spoke `destination`'s config through the hub, then a message to it.
    function _assertSealsTo(uint64 destination, EncryptionConfig memory config) internal {
        _deliverEncryptionConfig(hub, spoke, destination);
        // No sender, target or salt; the data is (alice, bob, 0xcafe) sealed by this spoke for
        // the destination under nonce 0 with the destination's config, as the mock seals it: led
        // by the config's key ID.
        bytes memory ciphertext = abi.encodePacked(
            KEY_ID,
            abi.encode(
                MockDomainEncryption.Sealed({
                    sealer: address(spoke),
                    sourceChainId: CHAIN_ID,
                    destinationChainId: destination,
                    sequenceNumber: 0,
                    keyId: KEY_ID,
                    scheme: uint8(config.scheme),
                    publicKey: config.publicKey,
                    plaintext: MessageLib.encodePlaintext(alice, bob, hex"cafe")
                })
            )
        );
        MessageLib.DomainMessage memory message = MessageLib.DomainMessage({
            sourceChainId: CHAIN_ID,
            destinationChainId: destination,
            from: address(0),
            to: address(0),
            sourceNonce: 0,
            salt: bytes32(0),
            data: ciphertext
        });
        bytes32 expectedHash = MessageLib.hashDomainMessage(message, block.chainid, address(hub));

        vm.expectEmit(address(spoke));
        emit IDomainSpoke.DomainMessageRecorded(expectedHash, abi.encode(message));
        vm.prank(alice);
        bytes32 messageId = spoke.sendDomainMessage(destination, bob, hex"cafe");

        assertEq(messageId, expectedHash);
        assertEq(spoke.domainMessageIds(0), expectedHash);
        assertEq(precompile.seals(), 1);
    }

    function test_sendDomainMessage_rejectsDestinationWithoutEncryptionConfig() public {
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IDomainSpoke.NoEncryptionConfig.selector, otherChainId));
        spoke.sendDomainMessage(otherChainId, bob, hex"cafe");
        assertEq(spoke.domainMessageCount(), 0);
        assertEq(precompile.seals(), 0);
    }

    function test_sendDomainMessage_rejectsAResultNoLongerThanThePlaintext() public {
        _registerDomain(hub, "other", K1);
        _deliverEncryptionConfig(hub, spoke, otherChainId);
        bytes memory plaintext = MessageLib.encodePlaintext(alice, bob, hex"cafe");
        bytes[2] memory results = [bytes(""), plaintext];
        for (uint256 i = 0; i < results.length; i++) {
            vm.mockCall(
                DOMAIN_ENCRYPTION_PRECOMPILE,
                abi.encodeWithSelector(IDomainEncryption.sealMessage.selector),
                abi.encode(results[i])
            );
            vm.prank(alice);
            vm.expectRevert(IDomainSpoke.InvalidCiphertext.selector);
            spoke.sendDomainMessage(otherChainId, bob, hex"cafe");
        }
        assertEq(spoke.domainMessageCount(), 0);
    }

    function test_sendDomainMessage_revertsWithoutThePrecompile() public {
        _registerDomain(hub, "other", K1);
        _deliverEncryptionConfig(hub, spoke, otherChainId);
        vm.etch(DOMAIN_ENCRYPTION_PRECOMPILE, "");
        // Without it, a message to the L1 gets no salt and one to a domain no ciphertext.
        uint64[2] memory destinations = [uint64(block.chainid), otherChainId];
        for (uint256 i = 0; i < destinations.length; i++) {
            vm.prank(alice);
            vm.expectRevert();
            spoke.sendDomainMessage(destinations[i], bob, hex"cafe");
        }
        assertEq(spoke.domainMessageCount(), 0);
    }

    // ---------------------------------------------------------------------
    // L1-sequenced domain transactions
    // ---------------------------------------------------------------------

    function test_sequenceToDomain_holdsFeeAndEmits() public {
        _register("fee", feeRecipient, ENCRYPTION_PUB_KEY, 1);

        vm.expectEmit(address(hub));
        emit IDomainHub.DomainTransactionSequenced(feeChainId, _sealed(hex"c0ffee"), 0.1 ether);
        vm.prank(alice);
        hub.sequenceToDomain{value: 0.1 ether}(feeChainId, _sealed(hex"c0ffee"));

        assertEq(hub.accruedFees(feeChainId), 0.1 ether);
        assertEq(address(hub).balance, 0.1 ether);
        assertEq(feeRecipient.balance, 0);
    }

    function test_domainBlockGasLimit_boundsEveryDomainPerL1Block() public {
        _register("fee", feeRecipient, ENCRYPTION_PUB_KEY, 1);
        uint256 price = hub.DOMAIN_GAS_PRICE();
        uint256 cap = hub.DOMAIN_BLOCK_GAS_LIMIT();

        // Sequencing and messages draw from one budget per domain and L1 block.
        vm.prank(alice);
        hub.sequenceToDomain{value: (cap - 300_000) * price}(CHAIN_ID, _sealed(hex"c0ffee"));
        vm.prank(alice);
        hub.sendL1Message{value: 300_000 * price}(CHAIN_ID, bob, hex"01");
        (uint64 blockNumber, uint192 gasSold) = hub.blockGas(CHAIN_ID);
        assertEq(blockNumber, block.number);
        assertEq(gasSold, cap);
        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(
                IDomainHub.DomainBlockGasLimitExceeded.selector, cap + _sequencingFee(7) / price, cap
            )
        );
        hub.sequenceToDomain{value: _sequencingFee(7)}(CHAIN_ID, _sealed(hex"c0ffee"));
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IDomainHub.DomainBlockGasLimitExceeded.selector, cap + 300_000, cap));
        hub.sendL1Message{value: 300_000 * price}(CHAIN_ID, bob, hex"01");

        // Other domains and later blocks have their own budgets.
        vm.prank(alice);
        hub.sendL1Message{value: 300_000 * price}(feeChainId, bob, hex"01");
        vm.roll(block.number + 1);
        vm.prank(alice);
        hub.sequenceToDomain{value: cap * price}(CHAIN_ID, _sealed(hex"c0ffee"));
        (, gasSold) = hub.blockGas(CHAIN_ID);
        assertEq(gasSold, cap);
    }

    function test_sequenceToDomain_rejectsAFeeBelowTheMinimum() public {
        // A transaction's intrinsic gas plus 10 per payload byte, at the domain gas price.
        uint256 minimum = hub.minSequencingFee(7);
        assertEq(minimum, (21_000 + 10 * 7) * hub.DOMAIN_GAS_PRICE());
        assertEq(minimum, _sequencingFee(7));

        vm.startPrank(alice);
        vm.expectRevert(abi.encodeWithSelector(IDomainHub.SequencingFeeTooLow.selector, minimum));
        hub.sequenceToDomain(CHAIN_ID, _sealed(hex"c0ffee"));
        vm.expectRevert(abi.encodeWithSelector(IDomainHub.SequencingFeeTooLow.selector, minimum));
        hub.sequenceToDomain{value: minimum - 1}(CHAIN_ID, _sealed(hex"c0ffee"));
        hub.sequenceToDomain{value: minimum}(CHAIN_ID, _sealed(hex"c0ffee"));
        // The same fee does not cover a longer payload.
        vm.expectRevert(abi.encodeWithSelector(IDomainHub.SequencingFeeTooLow.selector, hub.minSequencingFee(8)));
        hub.sequenceToDomain{value: minimum}(CHAIN_ID, _sealed(hex"c0ffee00"));
        vm.stopPrank();
    }

    function test_sequenceToDomain_rejectsATransactionNotUnderTheActiveKeyId() public {
        uint256 fee = _sequencingFee(7);
        bytes[4] memory payloads = [
            bytes(""), hex"000000", abi.encodePacked(uint32(0), hex"c0ffee"), abi.encodePacked(uint32(2), hex"c0ffee")
        ];
        vm.startPrank(alice);
        for (uint256 i = 0; i < payloads.length; i++) {
            vm.expectRevert(abi.encodeWithSelector(IDomainHub.InactiveEncryptionKey.selector, KEY_ID));
            hub.sequenceToDomain{value: fee}(CHAIN_ID, payloads[i]);
        }
        // The hub checks nothing after the key ID.
        hub.sequenceToDomain{value: fee}(CHAIN_ID, _sealed(""));
        vm.stopPrank();
        assertEq(hub.accruedFees(CHAIN_ID), fee);
    }

    function test_sequenceToDomain_followsTheActiveKeyId() public {
        uint32 active = 0x100;
        _setActiveKeyId(hub, CHAIN_ID, active);
        (uint32 keyId,) = hub.activeEncryptionConfig(CHAIN_ID);
        assertEq(keyId, active);

        uint256 fee = _sequencingFee(7);
        // Three bytes that read as the active key ID once padded to four, and the first key ID.
        bytes[2] memory payloads = [bytes(hex"000001"), _sealed(hex"c0ffee")];
        vm.startPrank(alice);
        for (uint256 i = 0; i < payloads.length; i++) {
            vm.expectRevert(abi.encodeWithSelector(IDomainHub.InactiveEncryptionKey.selector, active));
            hub.sequenceToDomain{value: fee}(CHAIN_ID, payloads[i]);
        }
        hub.sequenceToDomain{value: fee}(CHAIN_ID, abi.encodePacked(active, hex"c0ffee"));
        vm.stopPrank();
        assertEq(hub.accruedFees(CHAIN_ID), fee);
    }

    function test_sequenceToDomain_rejectsUnregisteredDomain() public {
        vm.expectRevert(abi.encodeWithSelector(IDomainHub.DomainNotRegistered.selector, uint64(9999)));
        hub.sequenceToDomain(9999, _sealed(hex"01"));
    }

    function test_sequenceToDomain_doesNotDependOnFeeRecipient() public {
        address rejecting = address(new RejectingFeeRecipient());
        _register("fee", rejecting, ENCRYPTION_PUB_KEY, 1);

        vm.expectEmit(address(hub));
        emit IDomainHub.DomainTransactionSequenced(feeChainId, _sealed(hex"01"), 0.1 ether);
        vm.prank(alice);
        hub.sequenceToDomain{value: 0.1 ether}(feeChainId, _sealed(hex"01"));
        assertEq(hub.accruedFees(feeChainId), 0.1 ether);
    }

    // ---------------------------------------------------------------------
    // Fee withdrawal
    // ---------------------------------------------------------------------

    function test_withdrawFees_paysRecipientAndClearsBalance() public {
        _register("fee", feeRecipient, ENCRYPTION_PUB_KEY, 1);
        _registerDomain(hub, "other", K1);
        vm.startPrank(alice);
        hub.sequenceToDomain{value: 0.1 ether}(feeChainId, _sealed(hex"c0ffee"));
        hub.sendL1Message{value: 0.05 ether}(feeChainId, bob, hex"01");
        hub.sendEncryptionConfig{value: 0.02 ether}(feeChainId, otherChainId);
        vm.stopPrank();
        assertEq(hub.accruedFees(feeChainId), 0.17 ether);

        vm.expectEmit(address(hub));
        emit IDomainHub.FeesWithdrawn(feeChainId, feeRecipient, 0.17 ether);
        vm.prank(stranger); // anyone may trigger the payment; it only ever goes to the recipient
        hub.withdrawFees(feeChainId);

        assertEq(feeRecipient.balance, 0.17 ether);
        assertEq(stranger.balance, 0);
        assertEq(hub.accruedFees(feeChainId), 0);
        assertEq(address(hub).balance, 0);
    }

    function test_withdrawFees_ignoresLargeReturnData() public {
        address recipient = address(new LargeReturnFeeRecipient());
        _register("fee", recipient, ENCRYPTION_PUB_KEY, 1);
        vm.prank(alice);
        hub.sequenceToDomain{value: 0.1 ether}(feeChainId, _sealed(hex"c0ffee"));

        hub.withdrawFees{gas: 750_000}(feeChainId);
        assertEq(recipient.balance, 0.1 ether);
        assertEq(hub.accruedFees(feeChainId), 0);
    }

    function test_withdrawFees_keepsDomainsSeparate() public {
        _register("fee", feeRecipient, ENCRYPTION_PUB_KEY, 1);
        vm.startPrank(alice);
        hub.sequenceToDomain{value: 0.1 ether}(feeChainId, _sealed(hex"c0ffee"));
        hub.sequenceToDomain{value: 0.3 ether}(CHAIN_ID, _sealed(hex"c0ffee"));
        vm.stopPrank();

        hub.withdrawFees(feeChainId);
        assertEq(feeRecipient.balance, 0.1 ether);
        assertEq(hub.accruedFees(CHAIN_ID), 0.3 ether);
        assertEq(address(hub).balance, 0.3 ether);
    }

    function test_withdrawFees_rejectsUnregisteredDomain() public {
        vm.expectRevert(abi.encodeWithSelector(IDomainHub.DomainNotRegistered.selector, uint64(9999)));
        hub.withdrawFees(9999);
    }

    function test_withdrawFees_revertsAndKeepsFeesIfRecipientRejects() public {
        address rejector = address(new RejectingFeeRecipient());
        _register("fee", rejector, ENCRYPTION_PUB_KEY, 1);
        vm.prank(alice);
        hub.sequenceToDomain{value: 0.1 ether}(feeChainId, _sealed(hex"c0ffee"));

        vm.expectRevert(abi.encodeWithSelector(IDomainHub.FeeTransferFailed.selector, rejector, 0.1 ether));
        hub.withdrawFees(feeChainId);
        assertEq(hub.accruedFees(feeChainId), 0.1 ether);
        assertEq(address(hub).balance, 0.1 ether);
    }

    function test_withdrawFees_reentrantRecipientIsPaidOnce() public {
        ReentrantFeeRecipient reentrant = new ReentrantFeeRecipient(hub, feeChainId);
        _register("fee", address(reentrant), ENCRYPTION_PUB_KEY, 1);
        vm.startPrank(alice);
        hub.sequenceToDomain{value: 0.1 ether}(feeChainId, _sealed(hex"c0ffee"));
        hub.sequenceToDomain{value: 0.3 ether}(CHAIN_ID, _sealed(hex"c0ffee"));
        vm.stopPrank();

        hub.withdrawFees(feeChainId);
        assertEq(address(reentrant).balance, 0.1 ether);
        // The other domain's fees are still in the hub.
        assertEq(hub.accruedFees(CHAIN_ID), 0.3 ether);
        assertEq(address(hub).balance, 0.3 ether);
    }
}

/// @dev Fee recipient without a payable fallback: any payment to it reverts.
contract RejectingFeeRecipient {}

contract LargeReturnFeeRecipient {
    receive() external payable {
        assembly {
            return(0, 0x700000)
        }
    }
}

/// @dev Fee recipient that asks for its domain's fees again while it is being paid.
contract ReentrantFeeRecipient {
    DomainHub internal immutable HUB;
    uint64 internal immutable DOMAIN;
    bool internal entered;

    constructor(DomainHub hub, uint64 domainChainId) {
        HUB = hub;
        DOMAIN = domainChainId;
    }

    receive() external payable {
        if (entered) return;
        entered = true;
        HUB.withdrawFees(DOMAIN);
    }
}

/// @dev Records the gas it was called with.
contract GasMeteringReceiver is IDomainMessageReceiver {
    uint256 public lastGas;

    function onDomainMessage(uint64, address, bytes calldata) external {
        lastGas = gasleft();
    }
}

/// @dev Reverts with empty return data.
contract EmptyRevertingReceiver is IDomainMessageReceiver {
    function onDomainMessage(uint64, address, bytes calldata) external pure {
        assembly {
            revert(0, 0)
        }
    }
}

/// @dev Burns every unit of gas it is given.
contract GasExhaustingReceiver is IDomainMessageReceiver {
    function onDomainMessage(uint64, address, bytes calldata) external pure {
        assembly {
            invalid()
        }
    }
}

/// @dev Reverts with far more return data than the caller could afford to copy.
contract ReturnBombReceiver is IDomainMessageReceiver {
    function onDomainMessage(uint64, address, bytes calldata) external pure {
        assembly {
            revert(0, 0x40000)
        }
    }
}

/// @dev Receiver that records what the spoke delivers, with a toggleable rejection mode to
/// exercise the failed-delivery path.
contract RecordingReceiver is IDomainMessageReceiver {
    uint256 public callCount;
    uint64 public lastSource;
    address public lastFrom;
    bytes public lastData;

    bool internal _rejecting;

    function setRejecting(bool rejecting) external {
        _rejecting = rejecting;
    }

    function onDomainMessage(uint64 sourceChainId, address from, bytes calldata data) external {
        require(!_rejecting, "RecordingReceiver: rejecting");
        callCount++;
        lastSource = sourceChainId;
        lastFrom = from;
        lastData = data;
    }
}
