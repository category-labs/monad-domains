// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {DomainSpoke} from "../src/DomainSpoke.sol";
import {IDomainAccessControl, IDomainAccessPolicy} from "../src/interfaces/IDomainAccessControl.sol";
import {TestERC20} from "./mocks/TestERC20.sol";
import {
    BrokenAcceptance,
    BrokenPolicy,
    CalldataPolicy,
    ConstantPolicy,
    FlagFallback,
    SelectivePolicy,
    SelfOnlyPolicy
} from "./mocks/AccessPolicies.sol";
import {DomainTestBase} from "./helpers/DomainTestBase.sol";

contract RevertingConstructor {
    error Refused(uint256 code);

    constructor() {
        revert Refused(7);
    }
}

contract DeploymentOwnershipExample {
    address public immutable owner;
    address public immutable constructorSender;

    constructor(address initialOwner) {
        owner = initialOwner;
        constructorSender = msg.sender;
    }
}

/// @dev The spoke's side of access control: deployment with a policy owner, naming a policy and
/// forwarding `canCall` to it. The stock rule table is covered by DomainAccessRules.t.sol.
contract DomainAccessControlTest is DomainTestBase {
    DomainSpoke internal spoke;
    address internal token;
    address internal allowAll;
    address internal denyAll;
    address internal policyOwner = makeAddr("policyOwner");
    address internal deployer = makeAddr("deployer");
    address internal outsider = makeAddr("outsider");
    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");

    function setUp() public {
        spoke = new DomainSpoke(7777, block.chainid, address(0x1234));
        vm.prank(deployer);
        token = spoke.deployContract(type(TestERC20).creationCode, policyOwner);
        allowAll = address(new ConstantPolicy(true));
        denyAll = address(new ConstantPolicy(false));
    }

    function _policy(address target, address policy) internal {
        vm.prank(policyOwner);
        spoke.setAccessPolicy(target, policy);
    }

    function _balance(address subject) internal pure returns (bytes memory) {
        return abi.encodeCall(IERC20.balanceOf, (subject));
    }

    function _assertAnswer(bytes memory query, bool expected) internal {
        vm.prank(address(spoke));
        (bool ok, bytes memory answer) = address(spoke).staticcall(query);
        assertTrue(ok);
        assertEq(answer, abi.encode(expected));
    }

    function _rejected(address policy) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IDomainAccessControl.PolicyRejectedTarget.selector, policy);
    }

    // ----- deployment -----

    function test_deploymentAssignsExplicitPolicyOwnerAndInstallsCode() public view {
        assertEq(spoke.policyOwners(token), policyOwner);
        assertTrue(token.code.length > 0);
        assertEq(TestERC20(token).name(), "Test Token");
        assertEq(TestERC20(token).symbol(), "TEST");
    }

    function test_deploymentEmitsCallerAndAssignedOwner() public {
        vm.expectEmit(false, true, true, true, address(spoke));
        emit IDomainAccessControl.ContractDeployed(address(0), deployer, bob);
        vm.prank(deployer);
        address deployed = spoke.deployContract(type(TestERC20).creationCode, bob);
        assertEq(spoke.policyOwners(deployed), bob);
    }

    function test_deploymentSeparatesPolicyOwnerFromConstructorOwner() public {
        bytes memory initCode = abi.encodePacked(type(DeploymentOwnershipExample).creationCode, abi.encode(alice));
        vm.prank(deployer);
        address deployed = spoke.deployContract(initCode, policyOwner);
        assertEq(spoke.policyOwners(deployed), policyOwner);
        assertEq(DeploymentOwnershipExample(deployed).owner(), alice);
        assertEq(DeploymentOwnershipExample(deployed).constructorSender(), address(spoke));
        vm.expectRevert(abi.encodeWithSelector(IDomainAccessControl.Unauthorized.selector, alice));
        vm.prank(alice);
        spoke.setAccessPolicy(deployed, denyAll);
    }

    function test_deploymentRejectsZeroPolicyOwnerBeforeCreatingContract() public {
        uint64 nonce = vm.getNonce(address(spoke));
        vm.expectRevert(IDomainAccessControl.ZeroAddress.selector);
        spoke.deployContract(type(TestERC20).creationCode, address(0));
        assertEq(vm.getNonce(address(spoke)), nonce);
    }

    function test_failedAndEmptyCodeDeploymentsRevertAndRestoreNonce() public {
        bytes memory noData = abi.encodeWithSelector(IDomainAccessControl.DeploymentFailed.selector, "");
        uint64 nonce = vm.getNonce(address(spoke));
        vm.expectRevert(noData);
        spoke.deployContract(hex"60006000fd", policyOwner); // constructor reverts with no data
        assertEq(vm.getNonce(address(spoke)), nonce);
        vm.expectRevert(noData);
        spoke.deployContract(hex"", policyOwner);
        assertEq(vm.getNonce(address(spoke)), nonce);
        vm.expectRevert(noData);
        spoke.deployContract(hex"60006000f3", policyOwner); // constructor returns no runtime code
        assertEq(vm.getNonce(address(spoke)), nonce);
    }

    function test_failedDeploymentCarriesTheConstructorsRevertData() public {
        bytes memory reason = abi.encodeWithSelector(RevertingConstructor.Refused.selector, 7);
        vm.expectRevert(abi.encodeWithSelector(IDomainAccessControl.DeploymentFailed.selector, reason));
        spoke.deployContract(type(RevertingConstructor).creationCode, policyOwner);
    }

    function test_repeatedDeploymentsHaveIndependentOwners() public {
        vm.prank(deployer);
        address other = spoke.deployContract(type(TestERC20).creationCode, bob);
        assertTrue(other != token);
        assertEq(spoke.policyOwners(token), policyOwner);
        assertEq(spoke.policyOwners(other), bob);
        vm.prank(bob);
        spoke.setAccessPolicy(other, denyAll);
        vm.expectRevert(abi.encodeWithSelector(IDomainAccessControl.Unauthorized.selector, bob));
        vm.prank(bob);
        spoke.setAccessPolicy(token, denyAll);
        assertFalse(_canCall(spoke, alice, other, _balance(alice)));
        assertTrue(_canCall(spoke, alice, token, _balance(alice)));
    }

    // ----- naming a policy -----

    function testFuzz_onlyThePolicyOwnerNamesThePolicy(address stranger) public {
        vm.assume(stranger != policyOwner);
        vm.assume(stranger != spoke.SYSTEM_RELAYER());
        _policy(token, denyAll);
        vm.startPrank(stranger);
        vm.expectRevert(abi.encodeWithSelector(IDomainAccessControl.Unauthorized.selector, stranger));
        spoke.setAccessPolicy(token, allowAll);
        vm.expectRevert(abi.encodeWithSelector(IDomainAccessControl.Unauthorized.selector, stranger));
        spoke.setAccessPolicy(token, address(0));
        vm.stopPrank();
        assertEq(spoke.accessPolicies(token), denyAll);
    }

    function test_cannotNameAPolicyForAnIndependentlyDeployedTarget() public {
        vm.prank(policyOwner);
        address independent = address(new TestERC20());
        assertEq(spoke.policyOwners(independent), address(0));
        vm.prank(policyOwner);
        vm.expectRevert(abi.encodeWithSelector(IDomainAccessControl.Unauthorized.selector, policyOwner));
        spoke.setAccessPolicy(independent, denyAll);
        assertTrue(_canCall(spoke, bob, independent, _balance(alice)));
    }

    function test_namingAPolicyStoresAndEmitsIt() public {
        vm.expectEmit(true, true, false, true, address(spoke));
        emit IDomainAccessControl.AccessPolicySet(token, denyAll);
        _policy(token, denyAll);
        assertEq(spoke.accessPolicies(token), denyAll);
    }

    function test_policyMustBeAContractOtherThanTheSpoke() public {
        vm.startPrank(policyOwner);
        vm.expectRevert(IDomainAccessControl.PolicyHasNoCode.selector);
        spoke.setAccessPolicy(token, outsider);
        vm.expectRevert(IDomainAccessControl.InvalidSelfPolicy.selector);
        spoke.setAccessPolicy(token, address(spoke));
        spoke.setAccessPolicy(token, address(0));
        vm.stopPrank();
        assertEq(spoke.accessPolicies(token), address(0));
    }

    function test_aPolicyServesOnlyTheTargetsItAccepts() public {
        SelectivePolicy policy = new SelectivePolicy();
        vm.prank(deployer);
        address other = spoke.deployContract(type(TestERC20).creationCode, policyOwner);
        // Accepting another target, or this one from another setter, accepts nothing here.
        policy.approve(other, policyOwner, true);
        policy.approve(token, deployer, true);
        policy.approve(token, token, true);
        vm.prank(policyOwner);
        vm.expectRevert(_rejected(address(policy)));
        spoke.setAccessPolicy(token, address(policy));
        assertEq(spoke.accessPolicies(token), address(0));
        assertTrue(_canCall(spoke, alice, token, _balance(alice)));

        policy.approve(token, policyOwner, true);
        vm.expectCall(address(policy), abi.encodeCall(IDomainAccessPolicy.acceptPolicyTarget, (token, policyOwner)), 1);
        _policy(token, address(policy));
        assertEq(spoke.accessPolicies(token), address(policy));
        assertFalse(_canCall(spoke, alice, token, _balance(alice)));
    }

    function test_acceptanceIsAskedOnlyWhenNaming() public {
        SelectivePolicy policy = new SelectivePolicy();
        policy.approve(token, policyOwner, true);
        _policy(token, address(policy));
        // A policy that would now refuse keeps the target it has.
        policy.approve(token, policyOwner, false);
        assertEq(spoke.accessPolicies(token), address(policy));
        assertFalse(_canCall(spoke, alice, token, _balance(alice)));
        // Naming it again asks again.
        vm.prank(policyOwner);
        vm.expectRevert(_rejected(address(policy)));
        spoke.setAccessPolicy(token, address(policy));
        assertEq(spoke.accessPolicies(token), address(policy));
        // Clearing the policy asks nobody.
        _policy(token, address(0));
        assertEq(spoke.accessPolicies(token), address(0));
    }

    function test_misansweringPoliciesAreRejected() public {
        for (uint8 i = 0; i <= uint8(type(BrokenAcceptance.Fault).max); i++) {
            address broken = address(new BrokenAcceptance(BrokenAcceptance.Fault(i)));
            vm.prank(policyOwner);
            vm.expectRevert(_rejected(broken));
            spoke.setAccessPolicy(token, broken);
            vm.prank(outsider);
            vm.expectRevert(_rejected(broken));
            spoke.selfRegisterPolicy(outsider, broken);
        }
        assertEq(spoke.accessPolicies(token), address(0));
        assertEq(spoke.policyOwners(outsider), address(0));
    }

    function test_aContractMayBeItsOwnPolicy() public {
        vm.prank(deployer);
        address selfGoverned = spoke.deployContract(type(SelfOnlyPolicy).creationCode, policyOwner);
        // It is not asked to accept itself.
        _policy(selfGoverned, selfGoverned);
        assertEq(spoke.accessPolicies(selfGoverned), selfGoverned);
        assertFalse(_canCall(spoke, alice, selfGoverned, hex""));
        // So no other contract can name it.
        vm.prank(policyOwner);
        vm.expectRevert(_rejected(selfGoverned));
        spoke.setAccessPolicy(token, selfGoverned);
        assertEq(spoke.accessPolicies(token), address(0));
    }

    /// @dev A fallback's answer, even a true, is no acceptance.
    function test_aContractThatDoesNotAcceptCannotBeNamedByOthers() public {
        vm.prank(deployer);
        address guarded = spoke.deployContract(type(FlagFallback).creationCode, policyOwner);
        FlagFallback(guarded).setFlag(true);
        _policy(guarded, denyAll);
        address unregistered = address(new FlagFallback());
        vm.prank(deployer);
        address own = spoke.deployContract(type(TestERC20).creationCode, bob);

        address[3] memory victims = [guarded, unregistered, token];
        for (uint256 i = 0; i < victims.length; i++) {
            vm.prank(bob);
            vm.expectRevert(_rejected(victims[i]));
            spoke.setAccessPolicy(own, victims[i]);
            vm.prank(outsider);
            vm.expectRevert(_rejected(victims[i]));
            spoke.selfRegisterPolicy(outsider, victims[i]);
        }
        assertEq(spoke.accessPolicies(own), address(0));
        assertEq(spoke.policyOwners(outsider), address(0));
    }

    // ----- verdicts -----

    function test_unconfiguredCallsAreAllowed() public {
        assertTrue(_canCall(spoke, bob, token, _balance(alice)));
        assertTrue(_canCall(spoke, bob, alice, hex""));
        assertTrue(_canCall(spoke, bob, address(spoke), hex""));
    }

    function test_policyVerdictDecidesEveryCallIntoItsTarget() public {
        _policy(token, denyAll);
        assertFalse(_canCall(spoke, alice, token, _balance(alice)));
        assertFalse(_canCall(spoke, policyOwner, token, _balance(alice)));
        assertFalse(_canCall(spoke, alice, token, hex""));
        // Other contexts are untouched.
        assertTrue(_canCall(spoke, alice, alice, _balance(alice)));
        _policy(token, allowAll);
        assertTrue(_canCall(spoke, outsider, token, _balance(alice)));
    }

    function test_policyReceivesCallerContextAndCalldata() public {
        bytes memory data = _balance(bob);
        address expecting = address(new CalldataPolicy(abi.encodeCall(spoke.canCall, (alice, token, data))));
        _policy(token, expecting);
        vm.prank(address(spoke));
        assertTrue(IDomainAccessControl(spoke).canCall({caller: alice, context: token, data: data}));
        assertFalse(_canCall(spoke, bob, token, data));
        assertFalse(_canCall(spoke, alice, token, _balance(alice)));
        assertFalse(_canCall(spoke, alice, token, abi.encodePacked(data, uint8(0))));
        // External callers cannot invoke DomainSpoke.canCall directly.
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(IDomainAccessControl.Unauthorized.selector, bob));
        spoke.canCall(alice, token, data);
        // The same policy named for another target sees that target as the context.
        vm.prank(deployer);
        address other = spoke.deployContract(type(TestERC20).creationCode, policyOwner);
        _policy(other, expecting);
        assertFalse(_canCall(spoke, alice, other, data));
    }

    function test_policyReceivesTheSpokesCalldataByteForByte() public {
        bytes memory query = abi.encodeCall(spoke.canCall, (alice, token, _balance(bob)));
        bytes memory extended = bytes.concat(query, hex"dead");
        _policy(token, address(new CalldataPolicy(extended)));
        _assertAnswer(extended, true);
        _assertAnswer(query, false);
    }

    function test_malformedArgumentsRevertWithOrWithoutAPolicy() public {
        _assertMalformedArgumentsRevert();
        _policy(token, allowAll);
        _assertMalformedArgumentsRevert();
    }

    function _assertMalformedArgumentsRevert() internal {
        bytes4 selector = spoke.canCall.selector;
        uint256 highBit = 1 << 160;
        // Empty data starts at offset 96 and has length zero.
        _assertAnswer(abi.encodeWithSelector(selector, alice, token, 96, 0), true);
        bytes[4] memory malformed = [
            abi.encodeWithSelector(selector, uint160(alice) | highBit, token, 96, 0),
            abi.encodeWithSelector(selector, alice, uint160(token) | highBit, 96, 0),
            abi.encodeWithSelector(selector, alice, token, 128, 0),
            abi.encodeWithSelector(selector, alice, token, 96, 1)
        ];
        for (uint256 i = 0; i < malformed.length; i++) {
            vm.prank(address(spoke));
            (bool ok,) = address(spoke).staticcall(malformed[i]);
            assertFalse(ok);
        }
    }

    function test_policyIsLookedUpByContextNotByCode() public {
        vm.prank(deployer);
        address implementation = spoke.deployContract(type(TestERC20).creationCode, policyOwner);
        bytes memory data = abi.encodeCall(IERC20.allowance, (alice, bob));
        _policy(implementation, denyAll);
        // The spoke itself looks up the policy by `context` alone (the execution client checks
        // both `recipient` and `code_address` separately for delegated/borrowed-code frames).
        assertTrue(_canCall(spoke, alice, token, data));
        assertFalse(_canCall(spoke, alice, implementation, data));
        _policy(token, allowAll);
        assertTrue(_canCall(spoke, alice, token, data));
        assertFalse(_canCall(spoke, alice, implementation, data));
    }

    function test_clearingThePolicyReopensTheTarget() public {
        _policy(token, denyAll);
        assertFalse(_canCall(spoke, alice, token, _balance(alice)));
        vm.expectEmit(true, true, false, true, address(spoke));
        emit IDomainAccessControl.AccessPolicySet(token, address(0));
        _policy(token, address(0));
        assertEq(spoke.accessPolicies(token), address(0));
        assertTrue(_canCall(spoke, alice, token, _balance(alice)));
    }

    function test_brokenPoliciesDenyWithoutReverting() public {
        for (uint8 i = 0; i <= uint8(type(BrokenPolicy.Fault).max); i++) {
            BrokenPolicy broken = new BrokenPolicy(BrokenPolicy.Fault(i));
            _policy(token, address(broken));
            // Bounded like the client's stipend, so the gas-burning variant ends.
            vm.prank(address(spoke));
            assertFalse(spoke.canCall{gas: 50_000}(alice, token, _balance(alice)));
            assertEq(broken.writes(), 0);
        }
    }

    function test_policyThatLostItsCodeDenies() public {
        _policy(token, allowAll);
        assertTrue(_canCall(spoke, alice, token, _balance(alice)));
        vm.etch(allowAll, hex"");
        assertFalse(_canCall(spoke, alice, token, _balance(alice)));
    }

    function test_directCanCallFromNonSpokeReverts() public {
        address[3] memory callers = [alice, bob, policyOwner];
        for (uint256 i = 0; i < callers.length; i++) {
            vm.prank(callers[i]);
            vm.expectRevert(abi.encodeWithSelector(IDomainAccessControl.Unauthorized.selector, callers[i]));
            spoke.canCall(alice, token, _balance(alice));
        }
        _policy(token, allowAll);
        for (uint256 i = 0; i < callers.length; i++) {
            vm.prank(callers[i]);
            vm.expectRevert(abi.encodeWithSelector(IDomainAccessControl.Unauthorized.selector, callers[i]));
            spoke.canCall(alice, token, _balance(alice));
        }
    }

    function testFuzz_directCanCallFromNonSpokeReverts(address caller) public {
        vm.assume(caller != address(spoke));
        _policy(token, allowAll);
        vm.prank(caller);
        vm.expectRevert(abi.encodeWithSelector(IDomainAccessControl.Unauthorized.selector, caller));
        spoke.canCall(alice, token, _balance(alice));
    }

    // ----- log readers -----

    function test_policyOwnerGrantsAndRevokesLogReaders() public {
        vm.expectEmit(true, true, false, true, address(spoke));
        emit IDomainAccessControl.LogReaderSet(token, alice, true);
        vm.prank(policyOwner);
        spoke.setLogReader(token, alice, true);
        assertTrue(spoke.logReaders(token, alice));
        assertFalse(spoke.logReaders(token, bob));

        vm.expectEmit(true, true, false, true, address(spoke));
        emit IDomainAccessControl.LogReaderSet(token, alice, false);
        vm.prank(policyOwner);
        spoke.setLogReader(token, alice, false);
        assertFalse(spoke.logReaders(token, alice));
    }

    function testFuzz_onlyThePolicyOwnerSetsLogReaders(address stranger, bool allowed) public {
        vm.assume(stranger != policyOwner);
        vm.assume(stranger != alice);
        vm.assume(stranger != spoke.SYSTEM_RELAYER());
        vm.prank(policyOwner);
        spoke.setLogReader(token, alice, true);
        vm.startPrank(stranger);
        vm.expectRevert(abi.encodeWithSelector(IDomainAccessControl.Unauthorized.selector, stranger));
        spoke.setLogReader(token, stranger, allowed);
        vm.expectRevert(abi.encodeWithSelector(IDomainAccessControl.Unauthorized.selector, stranger));
        spoke.setLogReader(token, alice, allowed);
        vm.stopPrank();
        assertFalse(spoke.logReaders(token, stranger));
        assertTrue(spoke.logReaders(token, alice));
    }

    function test_logReaderGrantIsScopedToItsTarget() public {
        vm.prank(deployer);
        address other = spoke.deployContract(type(TestERC20).creationCode, policyOwner);
        vm.prank(policyOwner);
        spoke.setLogReader(token, alice, true);
        assertTrue(spoke.logReaders(token, alice));
        assertFalse(spoke.logReaders(other, alice));
    }

    function test_cannotSetLogReadersForAnIndependentlyDeployedTarget() public {
        address independent = address(new TestERC20());
        vm.prank(policyOwner);
        vm.expectRevert(abi.encodeWithSelector(IDomainAccessControl.Unauthorized.selector, policyOwner));
        spoke.setLogReader(independent, alice, true);
    }

    /// @dev The domain RPC reads these two slots directly from state to authorize log reads.
    function test_logAccessStorageSlots() public {
        vm.prank(policyOwner);
        spoke.setLogReader(token, alice, true);
        bytes32 ownerSlot = keccak256(abi.encode(token, uint256(2)));
        bytes32 readerSlot = keccak256(abi.encode(alice, keccak256(abi.encode(token, uint256(6)))));
        assertEq(vm.load(address(spoke), ownerSlot), bytes32(uint256(uint160(policyOwner))));
        assertEq(vm.load(address(spoke), readerSlot), bytes32(uint256(1)));
    }
}
