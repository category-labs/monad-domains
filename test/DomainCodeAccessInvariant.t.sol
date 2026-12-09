// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {DomainSpoke} from "../src/DomainSpoke.sol";
import {IDomainAccessControl} from "../src/interfaces/IDomainAccessControl.sol";
import {ConstantPolicy} from "./mocks/AccessPolicies.sol";
import {TestERC20} from "./mocks/TestERC20.sol";

/// @notice Drives randomized policy, code-access, reader, and borrower transitions across multiple
/// targets and actors so the invariant suite can verify both the Solidity predicates and the
/// execution client / RPC direct-storage-slot formulas.
contract CodeAccessHandler is Test {
    DomainSpoke public immutable SPOKE;
    address public immutable ALLOW_ALL;
    address public immutable DENY_ALL;

    address[] internal _actors;
    address[] internal _targets;

    constructor() {
        SPOKE = new DomainSpoke(7777, block.chainid, address(0x1234));
        ALLOW_ALL = address(new ConstantPolicy(true));
        DENY_ALL = address(new ConstantPolicy(false));

        for (uint256 i = 0; i < 4; i++) {
            _actors.push(makeAddr(string.concat("actor", vm.toString(i))));
        }

        // Seed two spoke-deployed targets, one self-registered target, and one unregistered target.
        _targets.push(SPOKE.deployContract(type(TestERC20).creationCode, _actors[0]));
        _targets.push(SPOKE.deployContract(type(TestERC20).creationCode, _actors[1]));

        address selfRegistered = address(new TestERC20());
        vm.prank(selfRegistered);
        SPOKE.selfRegisterPolicy(_actors[2], DENY_ALL);
        _targets.push(selfRegistered);

        _targets.push(address(new TestERC20()));
    }

    function setAccessPolicy(uint256 targetSeed, uint256 policyChoice) external {
        address target = _pickTarget(targetSeed);
        address owner = SPOKE.policyOwners(target);
        if (owner == address(0)) return;

        address policy = address(0);
        uint256 choice = policyChoice % 3;
        if (choice == 1) policy = ALLOW_ALL;
        else if (choice == 2) policy = DENY_ALL;

        vm.prank(owner);
        SPOKE.setAccessPolicy(target, policy);
    }

    function setCodeAccess(uint256 targetSeed, uint8 rawAccess) external {
        address target = _pickTarget(targetSeed);
        address owner = SPOKE.policyOwners(target);
        if (owner == address(0)) return;

        IDomainAccessControl.CodeAccess access = IDomainAccessControl.CodeAccess(rawAccess % 3);
        vm.prank(owner);
        SPOKE.setCodeAccess(target, access);
    }

    function setCodeReader(uint256 targetSeed, uint256 actorSeed, bool allowed) external {
        address target = _pickTarget(targetSeed);
        address owner = SPOKE.policyOwners(target);
        if (owner == address(0)) return;

        address reader = _pickActor(actorSeed);
        vm.prank(owner);
        SPOKE.setCodeReader(target, reader, allowed);
    }

    function setCodeBorrower(uint256 targetSeed, uint256 actorSeed, bool allowed) external {
        address target = _pickTarget(targetSeed);
        address owner = SPOKE.policyOwners(target);
        if (owner == address(0)) return;

        address borrower = _pickActor(actorSeed);
        vm.prank(owner);
        SPOKE.setCodeBorrower(target, borrower, allowed);
    }

    function deployExtraTarget(uint256 ownerSeed) external {
        if (_targets.length >= 8) return;
        address owner = _pickActor(ownerSeed);
        _targets.push(SPOKE.deployContract(type(TestERC20).creationCode, owner));
    }

    function targetCount() external view returns (uint256) {
        return _targets.length;
    }

    function targetAt(uint256 index) external view returns (address) {
        return _targets[index];
    }

    function actorCount() external view returns (uint256) {
        return _actors.length;
    }

    function actorAt(uint256 index) external view returns (address) {
        return _actors[index];
    }

    function _pickTarget(uint256 seed) internal view returns (address) {
        return _targets[bound(seed, 0, _targets.length - 1)];
    }

    function _pickActor(uint256 seed) internal view returns (address) {
        return _actors[bound(seed, 0, _actors.length - 1)];
    }
}

/// forge-config: default.isolate = false
contract DomainCodeAccessInvariantTest is Test {
    CodeAccessHandler internal handler;
    DomainSpoke internal spoke;

    function setUp() public {
        handler = new CodeAccessHandler();
        spoke = handler.SPOKE();

        bytes4[] memory selectors = new bytes4[](5);
        selectors[0] = CodeAccessHandler.setAccessPolicy.selector;
        selectors[1] = CodeAccessHandler.setCodeAccess.selector;
        selectors[2] = CodeAccessHandler.setCodeReader.selector;
        selectors[3] = CodeAccessHandler.setCodeBorrower.selector;
        selectors[4] = CodeAccessHandler.deployExtraTarget.selector;
        targetSelector(FuzzSelector({addr: address(handler), selectors: selectors}));
        targetContract(address(handler));
    }

    /// @notice Direct storage-slot reads used by the execution client and domain RPC always agree
    /// with `isCodePrivate`, `canReadCode`, and `canBorrowCode`.
    function invariant_directSlotEvaluationMatchesSolidityViews() public view {
        uint256 nTargets = handler.targetCount();
        uint256 nActors = handler.actorCount();

        for (uint256 i = 0; i < nTargets; i++) {
            address target = handler.targetAt(i);
            bool expectedPrivate = _slotIsCodePrivate(target);
            assertEq(spoke.isCodePrivate(target), expectedPrivate, "isCodePrivate mismatch");

            // Private code always has a registered policy owner.
            if (expectedPrivate) {
                assertTrue(spoke.policyOwners(target) != address(0), "private code without owner");
                assertFalse(spoke.canReadCode(address(0), target), "zero address read private code");
                assertFalse(spoke.canBorrowCode(address(0), target), "zero address borrowed private code");
            }

            // Self-inspection and self-borrowing always succeed.
            assertTrue(spoke.canReadCode(target, target), "self read denied");
            assertTrue(spoke.canBorrowCode(target, target), "self borrow denied");

            for (uint256 j = 0; j < nActors; j++) {
                address actor = handler.actorAt(j);
                assertEq(spoke.canReadCode(actor, target), _slotCanReadCode(actor, target), "canReadCode slot mismatch");
                assertEq(
                    spoke.canBorrowCode(actor, target), _slotCanBorrowCode(actor, target), "canBorrowCode slot mismatch"
                );
            }
        }
    }

    function _slotIsCodePrivate(address target) internal view returns (bool) {
        uint256 access = uint256(vm.load(address(spoke), keccak256(abi.encode(target, uint256(8)))));
        if (access == uint256(IDomainAccessControl.CodeAccess.Public)) return false;
        if (access == uint256(IDomainAccessControl.CodeAccess.Private)) return true;
        return vm.load(address(spoke), keccak256(abi.encode(target, uint256(3)))) != bytes32(0);
    }

    function _slotCanReadCode(address reader, address target) internal view returns (bool) {
        if (reader == target) return true;
        if (!_slotIsCodePrivate(target)) return true;
        bytes32 ownerWord = vm.load(address(spoke), keccak256(abi.encode(target, uint256(2))));
        if (ownerWord != bytes32(0) && ownerWord == bytes32(uint256(uint160(reader)))) return true;
        bytes32 readerSlot = keccak256(abi.encode(reader, keccak256(abi.encode(target, uint256(9)))));
        return vm.load(address(spoke), readerSlot) != bytes32(0);
    }

    function _slotCanBorrowCode(address borrower, address target) internal view returns (bool) {
        if (borrower == target) return true;
        if (!_slotIsCodePrivate(target)) return true;
        bytes32 borrowerSlot = keccak256(abi.encode(borrower, keccak256(abi.encode(target, uint256(10)))));
        return vm.load(address(spoke), borrowerSlot) != bytes32(0);
    }
}
