// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.24;

import {BridgedERC20} from "../src/bridge/BridgedERC20.sol";
import {DomainBridge} from "../src/bridge/DomainBridge.sol";
import {DomainSpoke} from "../src/DomainSpoke.sol";
import {DomainAccessRules} from "../src/access/DomainAccessRules.sol";
import {IDomainAccessControl} from "../src/interfaces/IDomainAccessControl.sol";
import {MessageLib} from "../src/libraries/MessageLib.sol";
import {ConstantPolicy} from "./mocks/AccessPolicies.sol";
import {TestERC20} from "./mocks/TestERC20.sol";
import {DomainTestBase} from "./helpers/DomainTestBase.sol";

/// @dev Code inspection (`EXTCODE*`, `eth_getCode`) and code borrowing (`DELEGATECALL`,
/// `CALLCODE`, EIP-7702) access control on `DomainSpoke`, including storage-slot pinning for the
/// execution client and domain RPC.
contract DomainCodeAccessTest is DomainTestBase {
    DomainSpoke internal spoke;
    address internal target;
    address internal allowAll;
    address internal denyAll;
    address internal policyOwner = makeAddr("policyOwner");
    address internal deployer = makeAddr("deployer");
    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");
    address internal proxy = makeAddr("proxy");
    address internal auditor = makeAddr("auditor");

    IDomainAccessControl.CodeAccess internal constant DEFAULT_ACCESS = IDomainAccessControl.CodeAccess.Default;
    IDomainAccessControl.CodeAccess internal constant PUBLIC_ACCESS = IDomainAccessControl.CodeAccess.Public;
    IDomainAccessControl.CodeAccess internal constant PRIVATE_ACCESS = IDomainAccessControl.CodeAccess.Private;

    function setUp() public {
        spoke = new DomainSpoke(7777, block.chainid, address(0x1234));
        vm.prank(deployer);
        target = spoke.deployContract(type(TestERC20).creationCode, policyOwner);
        allowAll = address(new ConstantPolicy(true));
        denyAll = address(new ConstantPolicy(false));
    }

    function _setPolicy(address contractAddr, address policy) internal {
        vm.prank(policyOwner);
        spoke.setAccessPolicy(contractAddr, policy);
    }

    function _setCodeAccess(address contractAddr, IDomainAccessControl.CodeAccess access) internal {
        vm.prank(policyOwner);
        spoke.setCodeAccess(contractAddr, access);
    }

    // ----- default code access -----

    function test_unregisteredAndUnpoliciedContractsArePublicByDefault() public {
        address unregistered = address(new TestERC20());
        assertEq(uint8(spoke.codeAccess(unregistered)), uint8(DEFAULT_ACCESS));
        assertFalse(spoke.isCodePrivate(unregistered));
        assertTrue(spoke.canReadCode(alice, unregistered));
        assertTrue(spoke.canBorrowCode(alice, unregistered));

        assertEq(uint8(spoke.codeAccess(target)), uint8(DEFAULT_ACCESS));
        assertFalse(spoke.isCodePrivate(target));
        assertTrue(spoke.canReadCode(alice, target));
        assertTrue(spoke.canBorrowCode(alice, target));

        // The spoke itself is always public.
        assertFalse(spoke.isCodePrivate(address(spoke)));
        assertTrue(spoke.canReadCode(alice, address(spoke)));
        assertTrue(spoke.canBorrowCode(alice, address(spoke)));
    }

    function test_defaultModeTracksAccessPolicyAutomatically() public {
        assertFalse(spoke.isCodePrivate(target));

        // Naming any call policy makes bytecode private under Default.
        _setPolicy(target, allowAll);
        assertTrue(spoke.isCodePrivate(target));
        assertFalse(spoke.canReadCode(alice, target));
        assertFalse(spoke.canBorrowCode(alice, target));
        // Self-inspection, self-borrowing, and policy-owner inspection stay allowed.
        assertTrue(spoke.canReadCode(target, target));
        assertTrue(spoke.canBorrowCode(target, target));
        assertTrue(spoke.canReadCode(policyOwner, target));
        // Policy owner is not implicitly a borrower.
        assertFalse(spoke.canBorrowCode(policyOwner, target));

        // Clearing the call policy reopens bytecode under Default.
        _setPolicy(target, address(0));
        assertFalse(spoke.isCodePrivate(target));
        assertTrue(spoke.canReadCode(alice, target));
        assertTrue(spoke.canBorrowCode(alice, target));
    }

    // ----- explicit Public / Private modes -----

    function test_explicitPublicModeOverridesAccessPolicy() public {
        _setPolicy(target, denyAll);
        assertTrue(spoke.isCodePrivate(target));

        vm.expectEmit(true, false, false, true, address(spoke));
        emit IDomainAccessControl.CodeAccessSet(target, PUBLIC_ACCESS);
        _setCodeAccess(target, PUBLIC_ACCESS);

        assertEq(uint8(spoke.codeAccess(target)), uint8(PUBLIC_ACCESS));
        assertFalse(spoke.isCodePrivate(target));
        assertTrue(spoke.canReadCode(alice, target));
        assertTrue(spoke.canBorrowCode(alice, target));
        // Call access remains governed by the policy.
        assertFalse(spoke.canCall(alice, target, hex""));
    }

    function test_explicitPrivateModeProtectsUnpoliciedContractAndSurvivesPolicyClear() public {
        vm.expectEmit(true, false, false, true, address(spoke));
        emit IDomainAccessControl.CodeAccessSet(target, PRIVATE_ACCESS);
        _setCodeAccess(target, PRIVATE_ACCESS);

        assertEq(uint8(spoke.codeAccess(target)), uint8(PRIVATE_ACCESS));
        assertTrue(spoke.isCodePrivate(target));
        // Direct calls remain open while bytecode inspection and borrowing are restricted.
        assertTrue(spoke.canCall(alice, target, hex""));
        assertFalse(spoke.canReadCode(alice, target));
        assertFalse(spoke.canBorrowCode(alice, target));
        assertTrue(spoke.canReadCode(target, target));
        assertTrue(spoke.canReadCode(policyOwner, target));
        assertTrue(spoke.canBorrowCode(target, target));

        // Setting and clearing a call policy leaves explicit Private intact.
        _setPolicy(target, denyAll);
        _setPolicy(target, address(0));
        assertTrue(spoke.isCodePrivate(target));
        assertFalse(spoke.canReadCode(alice, target));
        assertFalse(spoke.canBorrowCode(alice, target));
    }

    // ----- code readers -----

    function test_policyOwnerGrantsAndRevokesCodeReaders() public {
        _setPolicy(target, denyAll);
        assertFalse(spoke.canReadCode(auditor, target));

        vm.expectEmit(true, true, false, true, address(spoke));
        emit IDomainAccessControl.CodeReaderSet(target, auditor, true);
        vm.prank(policyOwner);
        spoke.setCodeReader(target, auditor, true);

        assertTrue(spoke.codeReaders(target, auditor));
        assertTrue(spoke.canReadCode(auditor, target));
        assertFalse(spoke.canReadCode(bob, target));
        // Granting code read does not implicitly grant code borrowing.
        assertFalse(spoke.canBorrowCode(auditor, target));

        vm.expectEmit(true, true, false, true, address(spoke));
        emit IDomainAccessControl.CodeReaderSet(target, auditor, false);
        vm.prank(policyOwner);
        spoke.setCodeReader(target, auditor, false);

        assertFalse(spoke.codeReaders(target, auditor));
        assertFalse(spoke.canReadCode(auditor, target));
    }

    function test_codeReaderRejectsZeroAddressAndDeniesZeroWhenPrivate() public {
        _setPolicy(target, denyAll);
        vm.startPrank(policyOwner);
        vm.expectRevert(IDomainAccessControl.ZeroAddress.selector);
        spoke.setCodeReader(target, address(0), true);
        vm.expectRevert(IDomainAccessControl.ZeroAddress.selector);
        spoke.setCodeReader(target, address(0), false);
        vm.stopPrank();
        assertFalse(spoke.canReadCode(address(0), target));
    }

    function test_codeReaderGrantIsScopedToTargetAndPersistsAcrossModeChanges() public {
        vm.prank(deployer);
        address other = spoke.deployContract(type(TestERC20).creationCode, policyOwner);
        _setPolicy(target, denyAll);
        _setPolicy(other, denyAll);

        vm.prank(policyOwner);
        spoke.setCodeReader(target, auditor, true);

        assertTrue(spoke.canReadCode(auditor, target));
        assertFalse(spoke.canReadCode(auditor, other));

        // Toggle Public -> Private: explicit grant survives.
        _setCodeAccess(target, PUBLIC_ACCESS);
        assertTrue(spoke.canReadCode(bob, target));
        _setCodeAccess(target, PRIVATE_ACCESS);
        assertTrue(spoke.canReadCode(auditor, target));
        assertFalse(spoke.canReadCode(bob, target));
    }

    // ----- code borrowers -----

    function test_policyOwnerGrantsAndRevokesCodeBorrowers() public {
        _setPolicy(target, denyAll);
        assertFalse(spoke.canBorrowCode(proxy, target));

        vm.expectEmit(true, true, false, true, address(spoke));
        emit IDomainAccessControl.CodeBorrowerSet(target, proxy, true);
        vm.prank(policyOwner);
        spoke.setCodeBorrower(target, proxy, true);

        assertTrue(spoke.codeBorrowers(target, proxy));
        assertTrue(spoke.canBorrowCode(proxy, target));
        assertFalse(spoke.canBorrowCode(bob, target));
        // Granting code borrowing does not implicitly grant code inspection.
        assertFalse(spoke.canReadCode(proxy, target));

        vm.expectEmit(true, true, false, true, address(spoke));
        emit IDomainAccessControl.CodeBorrowerSet(target, proxy, false);
        vm.prank(policyOwner);
        spoke.setCodeBorrower(target, proxy, false);

        assertFalse(spoke.codeBorrowers(target, proxy));
        assertFalse(spoke.canBorrowCode(proxy, target));
    }

    function test_privateImplementationBehindProxyPattern() public {
        // An implementation can deny all direct calls while allowing a specific proxy to borrow
        // its bytecode via DELEGATECALL without exposing its code to attackers or even to the
        // proxy's EXTCODE* inspection.
        vm.prank(deployer);
        address implementation = spoke.deployContract(type(TestERC20).creationCode, policyOwner);
        _setPolicy(implementation, denyAll);

        vm.prank(policyOwner);
        spoke.setCodeBorrower(implementation, proxy, true);

        // Direct calls to the implementation are denied.
        assertFalse(spoke.canCall(alice, implementation, hex""));
        assertFalse(spoke.canCall(proxy, implementation, hex""));
        // Only the whitelisted proxy may borrow the implementation's code.
        assertTrue(spoke.canBorrowCode(proxy, implementation));
        assertFalse(spoke.canBorrowCode(alice, implementation));
        assertFalse(spoke.canBorrowCode(policyOwner, implementation));
        // Code inspection remains hidden from everyone except implementation and policyOwner.
        assertFalse(spoke.canReadCode(proxy, implementation));
        assertFalse(spoke.canReadCode(alice, implementation));
        assertTrue(spoke.canReadCode(policyOwner, implementation));
        assertTrue(spoke.canReadCode(implementation, implementation));
    }

    function test_codeBorrowerRejectsZeroAddressAndDeniesZeroWhenPrivate() public {
        _setPolicy(target, denyAll);
        vm.startPrank(policyOwner);
        vm.expectRevert(IDomainAccessControl.ZeroAddress.selector);
        spoke.setCodeBorrower(target, address(0), true);
        vm.expectRevert(IDomainAccessControl.ZeroAddress.selector);
        spoke.setCodeBorrower(target, address(0), false);
        vm.stopPrank();
        assertFalse(spoke.canBorrowCode(address(0), target));
    }

    function test_codeBorrowerGrantIsScopedToTargetAndPersistsAcrossModeChanges() public {
        vm.prank(deployer);
        address other = spoke.deployContract(type(TestERC20).creationCode, policyOwner);
        _setPolicy(target, denyAll);
        _setPolicy(other, denyAll);

        vm.prank(policyOwner);
        spoke.setCodeBorrower(target, proxy, true);

        assertTrue(spoke.canBorrowCode(proxy, target));
        assertFalse(spoke.canBorrowCode(proxy, other));

        _setCodeAccess(target, PUBLIC_ACCESS);
        assertTrue(spoke.canBorrowCode(bob, target));
        _setCodeAccess(target, PRIVATE_ACCESS);
        assertTrue(spoke.canBorrowCode(proxy, target));
        assertFalse(spoke.canBorrowCode(bob, target));
    }

    // ----- authorization -----

    function testFuzz_onlyThePolicyOwnerConfiguresCodeAccess(address stranger, bool allowed, uint8 rawAccess) public {
        vm.assume(stranger != policyOwner);
        vm.assume(stranger != spoke.SYSTEM_RELAYER());
        IDomainAccessControl.CodeAccess access = IDomainAccessControl.CodeAccess(rawAccess % 3);

        _setPolicy(target, denyAll);
        vm.startPrank(policyOwner);
        spoke.setCodeReader(target, auditor, true);
        spoke.setCodeBorrower(target, proxy, true);
        vm.stopPrank();

        vm.startPrank(stranger);
        vm.expectRevert(abi.encodeWithSelector(IDomainAccessControl.Unauthorized.selector, stranger));
        spoke.setCodeAccess(target, access);
        vm.expectRevert(abi.encodeWithSelector(IDomainAccessControl.Unauthorized.selector, stranger));
        spoke.setCodeReader(target, auditor, allowed);
        vm.expectRevert(abi.encodeWithSelector(IDomainAccessControl.Unauthorized.selector, stranger));
        spoke.setCodeBorrower(target, proxy, allowed);
        vm.stopPrank();

        assertEq(uint8(spoke.codeAccess(target)), uint8(DEFAULT_ACCESS));
        assertTrue(spoke.codeReaders(target, auditor));
        assertTrue(spoke.codeBorrowers(target, proxy));
    }

    function test_cannotConfigureCodeAccessForIndependentlyDeployedTarget() public {
        address independent = address(new TestERC20());
        vm.startPrank(policyOwner);
        vm.expectRevert(abi.encodeWithSelector(IDomainAccessControl.Unauthorized.selector, policyOwner));
        spoke.setCodeAccess(independent, PRIVATE_ACCESS);
        vm.expectRevert(abi.encodeWithSelector(IDomainAccessControl.Unauthorized.selector, policyOwner));
        spoke.setCodeReader(independent, auditor, true);
        vm.expectRevert(abi.encodeWithSelector(IDomainAccessControl.Unauthorized.selector, policyOwner));
        spoke.setCodeBorrower(independent, proxy, true);
        vm.stopPrank();
    }

    // ----- bridge integration -----

    /// forge-config: default.isolate = false
    function test_bridgedTokenHasPrivateCodeAutomaticallyUponDeployment() public {
        address l1Bridge = address(0x11B41D6E);
        address l1Token = address(0x70CE2);
        address rules = address(new DomainAccessRules(spoke));
        DomainBridge bridge = new DomainBridge(spoke, l1Bridge, policyOwner, rules);
        MessageLib.Message memory deposit = MessageLib.Message({
            sourceChainId: uint64(block.chainid),
            destinationChainId: spoke.DOMAIN_CHAIN_ID(),
            from: l1Bridge,
            to: address(bridge),
            data: MessageLib.encodeTransfer(alice, l1Token, 100 ether),
            nonce: 0
        });

        vm.prank(spoke.SYSTEM_RELAYER());
        spoke.relayL1Message(deposit);

        address bridgedToken = address(bridge.bridgedTokens(l1Token));
        assertTrue(bridgedToken != address(0));
        // BridgedERC20 self-registers an initial policy, so its bytecode (including BRIDGE,
        // L1_TOKEN, and _TOKEN_DECIMALS immutables) is private for both inspection and borrowing.
        assertTrue(spoke.isCodePrivate(bridgedToken));
        assertFalse(spoke.canReadCode(alice, bridgedToken));
        assertFalse(spoke.canBorrowCode(alice, bridgedToken));
        assertFalse(spoke.canBorrowCode(address(bridge), bridgedToken));
        assertTrue(spoke.canReadCode(policyOwner, bridgedToken));
        assertTrue(spoke.canReadCode(bridgedToken, bridgedToken));
        assertTrue(spoke.canBorrowCode(bridgedToken, bridgedToken));
    }

    function test_selfRegistrationProtectsCodeImmediatelyWhenInitialPolicyIsSet() public {
        address selfRegistered = address(new TestERC20());
        vm.prank(selfRegistered);
        spoke.selfRegisterPolicy(policyOwner, denyAll);

        assertTrue(spoke.isCodePrivate(selfRegistered));
        assertFalse(spoke.canReadCode(alice, selfRegistered));
        assertFalse(spoke.canBorrowCode(alice, selfRegistered));
        assertTrue(spoke.canReadCode(policyOwner, selfRegistered));
        assertTrue(spoke.canReadCode(selfRegistered, selfRegistered));
        assertTrue(spoke.canBorrowCode(selfRegistered, selfRegistered));

        address openSelfRegistered = address(new TestERC20());
        vm.prank(openSelfRegistered);
        spoke.selfRegisterPolicy(policyOwner, address(0));

        assertFalse(spoke.isCodePrivate(openSelfRegistered));
        assertTrue(spoke.canReadCode(alice, openSelfRegistered));
        assertTrue(spoke.canBorrowCode(alice, openSelfRegistered));
    }

    // ----- storage slot layout pinning -----

    /// @dev The domain execution client and RPC read these slots directly from state without
    /// calling into the EVM. Pin every access-control slot and verify direct `vm.load` evaluation
    /// matches the Solidity reference views.
    function test_codeAccessStorageSlots() public {
        _setPolicy(target, denyAll);
        _setCodeAccess(target, PRIVATE_ACCESS);
        vm.startPrank(policyOwner);
        spoke.setLogReader(target, alice, true);
        spoke.setCodeReader(target, auditor, true);
        spoke.setCodeBorrower(target, proxy, true);
        vm.stopPrank();

        bytes32 ownerSlot = keccak256(abi.encode(target, uint256(2)));
        bytes32 policySlot = keccak256(abi.encode(target, uint256(3)));
        bytes32 logReaderSlot = keccak256(abi.encode(alice, keccak256(abi.encode(target, uint256(6)))));
        bytes32 codeAccessSlot = keccak256(abi.encode(target, uint256(8)));
        bytes32 codeReaderSlot = keccak256(abi.encode(auditor, keccak256(abi.encode(target, uint256(9)))));
        bytes32 codeBorrowerSlot = keccak256(abi.encode(proxy, keccak256(abi.encode(target, uint256(10)))));

        assertEq(vm.load(address(spoke), ownerSlot), bytes32(uint256(uint160(policyOwner))));
        assertEq(vm.load(address(spoke), policySlot), bytes32(uint256(uint160(denyAll))));
        assertEq(vm.load(address(spoke), logReaderSlot), bytes32(uint256(1)));
        assertEq(vm.load(address(spoke), codeAccessSlot), bytes32(uint256(uint8(PRIVATE_ACCESS))));
        assertEq(vm.load(address(spoke), codeReaderSlot), bytes32(uint256(1)));
        assertEq(vm.load(address(spoke), codeBorrowerSlot), bytes32(uint256(1)));

        // Switching to Public writes 1 to slot 8; Default writes 0.
        _setCodeAccess(target, PUBLIC_ACCESS);
        assertEq(vm.load(address(spoke), codeAccessSlot), bytes32(uint256(1)));
        _setCodeAccess(target, DEFAULT_ACCESS);
        assertEq(vm.load(address(spoke), codeAccessSlot), bytes32(uint256(0)));
    }
}
