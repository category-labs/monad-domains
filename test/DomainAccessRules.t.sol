// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {DomainSpoke} from "../src/DomainSpoke.sol";
import {DomainAccessRules} from "../src/access/DomainAccessRules.sol";
import {DomainSpoke} from "../src/DomainSpoke.sol";
import {IDomainAccessControl, IDomainAccessPolicy} from "../src/interfaces/IDomainAccessControl.sol";
import {TestERC20} from "./mocks/TestERC20.sol";
import {DomainTestBase} from "./helpers/DomainTestBase.sol";

/// @dev The stock rule table, exercised through the spoke's `canCall` the way the client reaches it.
contract DomainAccessRulesTest is DomainTestBase {
    DomainSpoke internal spoke;
    DomainAccessRules internal rules;
    address internal token;
    address internal policyOwner = makeAddr("policyOwner");
    address internal deployer = makeAddr("deployer");
    address internal outsider = makeAddr("outsider");
    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");
    address internal reader = makeAddr("reader");
    bytes4 internal constant BALANCE_OF = IERC20.balanceOf.selector;
    bytes4 internal constant ALLOWANCE = IERC20.allowance.selector;
    bytes4 internal constant TOTAL_SUPPLY = IERC20.totalSupply.selector;
    DomainAccessRules.AccessMode internal constant OPEN = DomainAccessRules.AccessMode.Open;
    DomainAccessRules.AccessMode internal constant SUBJECT_MATCH = DomainAccessRules.AccessMode.SubjectMatch;
    DomainAccessRules.AccessMode internal constant READERS_ONLY = DomainAccessRules.AccessMode.ReadersOnly;

    function setUp() public {
        spoke = new DomainSpoke(7777, block.chainid, address(0x1234));
        rules = new DomainAccessRules(spoke);
        token = _governed(policyOwner);
    }

    /// @dev Deploys a token through the spoke and names the rule table as its policy.
    function _governed(address owner) internal returns (address target) {
        vm.prank(deployer);
        target = spoke.deployContract(type(TestERC20).creationCode, owner);
        vm.prank(owner);
        spoke.setAccessPolicy(target, address(rules));
    }

    /// @dev `subjects` is the SubjectMatch bit mask: bit i admits the address in argument word i.
    function _rule(address target, bytes4 selector, DomainAccessRules.AccessMode mode, uint16 subjects) internal {
        vm.prank(policyOwner);
        rules.setAccessControl(target, selector, mode, subjects);
    }

    function _reader(address target, bytes4 selector, address account, bool allowed) internal {
        vm.prank(policyOwner);
        rules.setReaderAllowed(target, selector, account, allowed);
    }

    function _balance(address subject) internal pure returns (bytes memory) {
        return abi.encodeCall(IERC20.balanceOf, (subject));
    }

    function _assertRule(bytes4 selector, DomainAccessRules.AccessMode mode, uint16 subjects) internal view {
        (DomainAccessRules.AccessMode storedMode, uint16 storedSubjects) = rules.accessControl(token, selector);
        assertEq(uint8(storedMode), uint8(mode));
        assertEq(storedSubjects, subjects);
    }

    function test_constructorRecordsTheSpokeAndRejectsZero() public {
        assertEq(address(rules.SPOKE()), address(spoke));
        vm.expectRevert(DomainAccessRules.ZeroSpoke.selector);
        new DomainAccessRules(IDomainAccessControl(address(0)));
    }

    function testFuzz_tableAcceptsEveryTarget(address target, address setter) public view {
        assertEq(rules.acceptPolicyTarget(target, setter), IDomainAccessPolicy.acceptPolicyTarget.selector);
    }

    function test_rulesApplyOnlyOnceNamedAsThePolicy() public {
        vm.prank(deployer);
        address unnamed = spoke.deployContract(type(TestERC20).creationCode, policyOwner);
        _rule(unnamed, BALANCE_OF, READERS_ONLY, 0);
        vm.prank(address(spoke));
        assertFalse(rules.canCall(alice, unnamed, _balance(alice)));
        assertTrue(_canCall(spoke, alice, unnamed, _balance(alice)));
        vm.prank(policyOwner);
        spoke.setAccessPolicy(unnamed, address(rules));
        assertFalse(_canCall(spoke, alice, unnamed, _balance(alice)));
    }

    function test_rulesBuiltForAnotherSpokeIgnoreThisSpokesOwners() public {
        DomainSpoke otherSpoke = new DomainSpoke(7778, block.chainid, address(0x1234));
        DomainAccessRules foreign = new DomainAccessRules(otherSpoke);
        vm.prank(policyOwner);
        vm.expectRevert(DomainAccessRules.NotPolicyOwner.selector);
        foreign.setAccessControl(token, BALANCE_OF, READERS_ONLY, 0);
        // Naming a rule table bound to another spoke fails closed because `foreign.canCall` requires `otherSpoke`.
        vm.prank(policyOwner);
        spoke.setAccessPolicy(token, address(foreign));
        assertFalse(_canCall(spoke, bob, token, _balance(alice)));
    }

    function test_rowsSurviveClearingAndRenamingThePolicy() public {
        _rule(token, BALANCE_OF, SUBJECT_MATCH, 1);
        _reader(token, BALANCE_OF, reader, true);
        vm.prank(policyOwner);
        spoke.setAccessPolicy(token, address(0));
        assertTrue(_canCall(spoke, bob, token, _balance(alice)));
        vm.prank(policyOwner);
        spoke.setAccessPolicy(token, address(rules));
        assertFalse(_canCall(spoke, bob, token, _balance(alice)));
        assertTrue(_canCall(spoke, reader, token, _balance(alice)));
    }

    function testFuzz_onlyPolicyOwnerCanConfigureRulesAndReaders(address stranger) public {
        vm.assume(stranger != policyOwner);
        vm.assume(stranger != spoke.SYSTEM_RELAYER());
        _rule(token, BALANCE_OF, SUBJECT_MATCH, 1);
        _reader(token, BALANCE_OF, reader, true);
        vm.startPrank(stranger);
        vm.expectRevert(DomainAccessRules.NotPolicyOwner.selector);
        rules.setAccessControl(token, BALANCE_OF, SUBJECT_MATCH, 2);
        vm.expectRevert(DomainAccessRules.NotPolicyOwner.selector);
        rules.setAccessControl(token, BALANCE_OF, OPEN, 0);
        vm.expectRevert(DomainAccessRules.NotPolicyOwner.selector);
        rules.setReaderAllowed(token, BALANCE_OF, stranger, true);
        vm.expectRevert(DomainAccessRules.NotPolicyOwner.selector);
        rules.setReaderAllowed(token, BALANCE_OF, reader, false);
        vm.stopPrank();
    }

    function test_ownersConfigureOnlyTheirOwnTargets() public {
        address other = _governed(bob);
        vm.prank(bob);
        rules.setAccessControl(other, BALANCE_OF, SUBJECT_MATCH, 1);
        vm.expectRevert(DomainAccessRules.NotPolicyOwner.selector);
        vm.prank(bob);
        rules.setAccessControl(token, BALANCE_OF, SUBJECT_MATCH, 1);
        assertFalse(_canCall(spoke, alice, other, _balance(bob)));
        assertTrue(_canCall(spoke, alice, token, _balance(bob)));
    }

    function test_cannotConfigureIndependentlyDeployedTarget() public {
        vm.prank(policyOwner);
        address independent = address(new TestERC20());
        assertEq(spoke.policyOwners(independent), address(0));
        vm.startPrank(policyOwner);
        vm.expectRevert(DomainAccessRules.NotPolicyOwner.selector);
        rules.setAccessControl(independent, BALANCE_OF, SUBJECT_MATCH, 1);
        vm.expectRevert(DomainAccessRules.NotPolicyOwner.selector);
        rules.setReaderAllowed(independent, BALANCE_OF, reader, true);
        vm.stopPrank();
    }

    function test_unconfiguredSelectorsAreAllowed() public {
        assertTrue(_canCall(spoke, bob, token, _balance(alice)));
        vm.prank(address(spoke));
        assertTrue(rules.canCall(bob, token, _balance(alice)));
        assertTrue(_canCall(spoke, bob, token, hex""));
    }

    function test_directRulesCanCallFromNonSpokeReverts() public {
        address[3] memory callers = [alice, bob, policyOwner];
        for (uint256 i = 0; i < callers.length; i++) {
            vm.prank(callers[i]);
            vm.expectRevert(DomainAccessRules.NotSpoke.selector);
            rules.canCall(alice, token, _balance(alice));
        }
    }

    function test_subjectMatchAllowsSubjectAndApprovedReaders() public {
        _rule(token, BALANCE_OF, SUBJECT_MATCH, 1);
        _reader(token, BALANCE_OF, reader, true);
        _assertRule(BALANCE_OF, SUBJECT_MATCH, 1);
        assertTrue(rules.approvedReaders(token, BALANCE_OF, reader));
        assertTrue(_canCall(spoke, alice, token, _balance(alice)));
        assertTrue(_canCall(spoke, bob, token, _balance(bob)));
        assertTrue(_canCall(spoke, reader, token, _balance(alice)));
        assertTrue(_canCall(spoke, reader, token, _balance(bob)));
        assertTrue(_canCall(spoke, reader, token, abi.encodePacked(BALANCE_OF)));
        assertFalse(_canCall(spoke, bob, token, _balance(alice)));
        // External callers cannot invoke DomainSpoke.canCall directly even if they are approved readers.
        vm.prank(reader);
        vm.expectRevert(DomainSpoke.Unauthorized.selector);
        spoke.canCall(bob, token, _balance(alice));
        // Neither the policyOwner nor an unrelated account gets an implicit reader grant.
        assertFalse(_canCall(spoke, policyOwner, token, _balance(alice)));
        assertFalse(_canCall(spoke, outsider, token, _balance(alice)));
    }

    function test_readersOnlyAllowsOnlyApprovedReaders() public {
        bytes memory data = abi.encodeCall(IERC20.totalSupply, ());
        _rule(token, TOTAL_SUPPLY, READERS_ONLY, 7);
        _assertRule(TOTAL_SUPPLY, READERS_ONLY, 0);
        assertFalse(_canCall(spoke, alice, token, data));
        assertFalse(_canCall(spoke, alice, token, abi.encodePacked(TOTAL_SUPPLY, abi.encode(alice))));
        assertFalse(_canCall(spoke, policyOwner, token, data));
        _reader(token, TOTAL_SUPPLY, reader, true);
        assertTrue(_canCall(spoke, reader, token, data));
        // The subject argument is ignored, so even the subject is denied.
        _rule(token, BALANCE_OF, READERS_ONLY, 0);
        assertFalse(_canCall(spoke, alice, token, _balance(alice)));
    }

    function test_rulesAndGrantsAreScopedToTargetAndSelector() public {
        address other = _governed(policyOwner);
        _rule(token, BALANCE_OF, SUBJECT_MATCH, 1);
        _rule(other, BALANCE_OF, SUBJECT_MATCH, 1);
        _rule(token, ALLOWANCE, SUBJECT_MATCH, 1);
        _reader(token, BALANCE_OF, reader, true);
        assertTrue(_canCall(spoke, reader, token, _balance(alice)));
        assertFalse(_canCall(spoke, reader, other, _balance(alice)));
        assertFalse(_canCall(spoke, reader, token, abi.encodeCall(IERC20.allowance, (alice, bob))));
        assertTrue(_canCall(spoke, reader, token, abi.encodeCall(IERC20.totalSupply, ())));
    }

    function test_policyOwnerCanRevokeReaderWithoutBlockingSubject() public {
        _rule(token, BALANCE_OF, SUBJECT_MATCH, 1);
        vm.expectEmit(true, true, true, true, address(rules));
        emit DomainAccessRules.ReaderAllowedSet(token, BALANCE_OF, reader, true);
        _reader(token, BALANCE_OF, reader, true);
        assertTrue(_canCall(spoke, reader, token, _balance(alice)));
        vm.expectEmit(true, true, true, true, address(rules));
        emit DomainAccessRules.ReaderAllowedSet(token, BALANCE_OF, reader, false);
        _reader(token, BALANCE_OF, reader, false);
        assertFalse(rules.approvedReaders(token, BALANCE_OF, reader));
        assertFalse(_canCall(spoke, reader, token, _balance(alice)));
        assertTrue(_canCall(spoke, alice, token, _balance(alice)));
    }

    function test_policyOwnerCanChangeArgumentAndDisableRestriction() public {
        bytes memory data = abi.encodeCall(IERC20.allowance, (alice, bob));
        _rule(token, ALLOWANCE, SUBJECT_MATCH, 2);
        _assertRule(ALLOWANCE, SUBJECT_MATCH, 2);
        assertTrue(_canCall(spoke, bob, token, data));
        assertFalse(_canCall(spoke, alice, token, data));
        _rule(token, ALLOWANCE, SUBJECT_MATCH, 1);
        assertTrue(_canCall(spoke, alice, token, data));
        assertFalse(_canCall(spoke, bob, token, data));
        _rule(token, ALLOWANCE, OPEN, 42);
        _assertRule(ALLOWANCE, OPEN, 0);
        assertTrue(_canCall(spoke, reader, token, data));
    }

    function test_subjectMatchAdmitsAnyListedArgument() public {
        // allowance(owner, spender): readable by the owner (word 0) or the spender (word 1).
        bytes memory data = abi.encodeCall(IERC20.allowance, (alice, bob));
        vm.expectEmit(true, true, false, true, address(rules));
        emit DomainAccessRules.AccessControlSet(token, ALLOWANCE, SUBJECT_MATCH, 3);
        _rule(token, ALLOWANCE, SUBJECT_MATCH, 3);
        _assertRule(ALLOWANCE, SUBJECT_MATCH, 3);
        assertTrue(_canCall(spoke, alice, token, data));
        assertTrue(_canCall(spoke, bob, token, data));
        assertFalse(_canCall(spoke, outsider, token, data));
        assertFalse(_canCall(spoke, policyOwner, token, data));
        _reader(token, ALLOWANCE, reader, true);
        assertTrue(_canCall(spoke, reader, token, data));

        // A listed word the calldata does not reach cannot match; the others still can.
        bytes memory ownerOnly = abi.encodePacked(ALLOWANCE, abi.encode(alice));
        assertTrue(_canCall(spoke, alice, token, ownerOnly));
        assertFalse(_canCall(spoke, bob, token, ownerOnly));

        // A malformed listed word denies even when another listed word matches the caller,
        // whichever of the two comes first.
        bytes memory malformedSpender = abi.encodePacked(ALLOWANCE, abi.encode(alice), uint256(1) << 160 | uint160(bob));
        assertFalse(_canCall(spoke, alice, token, malformedSpender));
        assertTrue(_canCall(spoke, reader, token, malformedSpender));
        bytes memory malformedOwner = abi.encodePacked(ALLOWANCE, uint256(1) << 160 | uint160(alice), abi.encode(bob));
        assertFalse(_canCall(spoke, bob, token, malformedOwner));
    }

    function test_malformedWordOutsideTheMaskIsIgnored() public {
        _rule(token, ALLOWANCE, SUBJECT_MATCH, 1);
        bytes memory malformedSpender = abi.encodePacked(ALLOWANCE, abi.encode(alice), uint256(1) << 160 | uint160(bob));
        assertTrue(_canCall(spoke, alice, token, malformedSpender));
        assertFalse(_canCall(spoke, bob, token, malformedSpender));
    }

    function test_subjectMatchRequiresASubjectArgument() public {
        _rule(token, ALLOWANCE, SUBJECT_MATCH, 3);
        vm.prank(policyOwner);
        vm.expectRevert(DomainAccessRules.NoSubjectArguments.selector);
        rules.setAccessControl(token, ALLOWANCE, SUBJECT_MATCH, 0);
        _assertRule(ALLOWANCE, SUBJECT_MATCH, 3);
    }

    function test_canCallFitsTheClientStipend() public {
        // The widest rule with the caller in the last listed word must stay well inside the
        // client's 50,000 gas stipend; a node charges more for cold access than Forge does.
        _rule(token, ALLOWANCE, SUBJECT_MATCH, type(uint16).max);
        bytes memory data = abi.encodePacked(ALLOWANCE);
        for (uint256 i = 0; i < 15; i++) {
            data = abi.encodePacked(data, abi.encode(bob));
        }
        data = abi.encodePacked(data, abi.encode(alice));
        vm.prank(address(spoke));
        assertTrue(spoke.canCall{gas: 50_000}(alice, token, data));
        vm.prank(address(spoke));
        assertFalse(spoke.canCall{gas: 50_000}(outsider, token, data));
    }

    function test_readerGrantsPersistAcrossModeChanges() public {
        _rule(token, BALANCE_OF, SUBJECT_MATCH, 1);
        _reader(token, BALANCE_OF, reader, true);
        _rule(token, BALANCE_OF, OPEN, 0);
        assertTrue(_canCall(spoke, bob, token, _balance(alice)));
        _rule(token, BALANCE_OF, READERS_ONLY, 0);
        assertTrue(_canCall(spoke, reader, token, _balance(alice)));
        assertFalse(_canCall(spoke, alice, token, _balance(alice)));
    }

    function test_zeroSelectorRestrictionDeniesShortCalldata() public {
        _rule(token, bytes4(0), SUBJECT_MATCH, 1);
        assertFalse(_canCall(spoke, alice, token, hex""));
        assertFalse(_canCall(spoke, alice, token, hex"12"));
        assertFalse(_canCall(spoke, alice, token, hex"1234"));
        assertFalse(_canCall(spoke, alice, token, hex"123456"));
        assertFalse(_canCall(spoke, alice, token, hex"00000000"));
        assertTrue(_canCall(spoke, alice, token, abi.encodePacked(bytes4(0), abi.encode(alice))));
        assertTrue(_canCall(spoke, alice, token, hex"12345678"));
    }

    function testFuzz_malformedSubjectDeniesWithoutReverting(address subject, uint96 highBits, uint8 length) public {
        _rule(token, BALANCE_OF, SUBJECT_MATCH, 1);
        assertTrue(_canCall(spoke, subject, token, _balance(subject)));
        uint256 word = (uint256(highBits) << 160) | uint160(subject);
        bytes memory encoded = abi.encodePacked(BALANCE_OF, word);
        assertEq(_canCall(spoke, subject, token, encoded), highBits == 0);
        bytes memory truncated = abi.encodePacked(BALANCE_OF, new bytes(uint256(length) % 32));
        assertFalse(_canCall(spoke, subject, token, truncated));
    }

    function test_subjectBitsBeyondCalldataCannotMatch() public {
        _rule(token, BALANCE_OF, SUBJECT_MATCH, uint16(1) << 15);
        assertFalse(_canCall(spoke, alice, token, _balance(alice)));
        _rule(token, BALANCE_OF, SUBJECT_MATCH, type(uint16).max);
        assertTrue(_canCall(spoke, alice, token, _balance(alice)));
        assertFalse(_canCall(spoke, bob, token, _balance(alice)));
    }
}
