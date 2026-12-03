// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {DomainSpoke} from "../src/DomainSpoke.sol";
import {IDomainAccessControl, IDomainAccessPolicy} from "../src/interfaces/IDomainAccessControl.sol";
import {ConstantPolicy} from "./mocks/AccessPolicies.sol";

contract UnclaimedNode is IDomainAccessPolicy {
    function canCall(address, address, bytes calldata) external pure returns (bool) {
        return true;
    }

    function optInAsPolicy(IDomainAccessControl spoke) external {
        spoke.registerPolicy();
    }

    function registerAsTarget(IDomainAccessControl spoke, address owner, address policy) external {
        spoke.selfRegisterPolicy(owner, policy);
    }
}

contract ConstructorSelfRegisteringNode is IDomainAccessPolicy {
    constructor(IDomainAccessControl spoke, address owner, address policy) {
        spoke.selfRegisterPolicy(owner, policy);
    }

    function canCall(address, address, bytes calldata) external pure returns (bool) {
        return true;
    }
}

/// @notice Exercises arbitrary sequences of spoke deployments, constructor policy opt-ins,
/// constructor self-registrations, delayed opt-ins / self-registrations on plain-CREATE
/// contracts, and policy updates/clears across multiple actors while keeping
/// `fail_on_revert = true` happy by catching expected `DomainSpoke` custom errors.
contract AccessControlHandler is Test {
    uint256 internal constant MAX_NODES = 20;
    bytes4 internal constant PANIC_SELECTOR = 0x4e487b71;

    DomainSpoke public immutable SPOKE;

    address[] internal _actors;
    address[] internal _nodes;
    UnclaimedNode[] internal _flexibleNodes;

    constructor() {
        SPOKE = new DomainSpoke(7777, block.chainid, address(0x1234));

        for (uint256 i = 0; i < 3; i++) {
            _actors.push(makeAddr(string.concat("actor", vm.toString(i))));
        }

        // Registered shared policies.
        _nodes.push(address(new ConstantPolicy(SPOKE, true)));
        _nodes.push(address(new ConstantPolicy(SPOKE, false)));

        // Plain-CREATE unclaimed contracts that may later opt in as policies or targets.
        for (uint256 i = 0; i < 4; i++) {
            UnclaimedNode node = new UnclaimedNode();
            _flexibleNodes.push(node);
            _nodes.push(address(node));
        }

        // Owned contracts deployed through the spoke across all actors.
        for (uint256 i = 0; i < _actors.length; i++) {
            UnclaimedNode deployed = UnclaimedNode(SPOKE.deployContract(type(UnclaimedNode).creationCode, _actors[i]));
            _flexibleNodes.push(deployed);
            _nodes.push(address(deployed));
        }
    }

    function deployViaSpoke(uint256 ownerSeed, bool tryPolicyConstructor) external {
        if (_nodes.length >= MAX_NODES) return;
        address owner = _pickActor(ownerSeed);
        bytes memory initCode = tryPolicyConstructor
            ? abi.encodePacked(type(ConstantPolicy).creationCode, abi.encode(SPOKE, true))
            : type(UnclaimedNode).creationCode;
        try SPOKE.deployContract(initCode, owner) returns (address deployed) {
            if (!tryPolicyConstructor) {
                _flexibleNodes.push(UnclaimedNode(deployed));
            }
            _nodes.push(deployed);
        } catch (bytes memory reason) {
            _rethrowIfPanic(reason);
        }
    }

    function deployConstructorPolicy(bool verdict) external {
        if (_nodes.length >= MAX_NODES) return;
        address created = address(new ConstantPolicy(SPOKE, verdict));
        _nodes.push(created);
    }

    function deployConstructorSelfRegistering(uint256 ownerSeed, uint256 policySeed) external {
        if (_nodes.length >= MAX_NODES) return;
        address owner = _pickActor(ownerSeed);
        address predicted = vm.computeCreateAddress(address(this), vm.getNonce(address(this)));
        address initialPolicy = _pickPolicyCandidate(predicted, policySeed);
        try new ConstructorSelfRegisteringNode(SPOKE, owner, initialPolicy) returns (
            ConstructorSelfRegisteringNode created
        ) {
            _nodes.push(address(created));
        } catch (bytes memory reason) {
            _rethrowIfPanic(reason);
        }
    }

    function deployPlainUnclaimed(uint256) external {
        if (_nodes.length >= MAX_NODES) return;
        UnclaimedNode node = new UnclaimedNode();
        _flexibleNodes.push(node);
        _nodes.push(address(node));
    }

    function deferredOptInAsPolicy(uint256 nodeSeed) external {
        UnclaimedNode candidate = _flexibleNodes[bound(nodeSeed, 0, _flexibleNodes.length - 1)];
        try candidate.optInAsPolicy(SPOKE) {}
        catch (bytes memory reason) {
            _rethrowIfPanic(reason);
        }
    }

    function deferredRegisterAsTarget(uint256 nodeSeed, uint256 ownerSeed, uint256 policySeed) external {
        UnclaimedNode candidate = _flexibleNodes[bound(nodeSeed, 0, _flexibleNodes.length - 1)];
        address owner = _pickActor(ownerSeed);
        address initialPolicy = _pickPolicyCandidate(address(candidate), policySeed);
        try candidate.registerAsTarget(SPOKE, owner, initialPolicy) {}
        catch (bytes memory reason) {
            _rethrowIfPanic(reason);
        }
    }

    function setPolicyAsActor(uint256 callerSeed, uint256 targetSeed, uint256 policySeed) external {
        address caller = _pickActor(callerSeed);
        address target = _pickNode(targetSeed);
        address policy = _pickPolicyCandidate(target, policySeed);
        vm.prank(caller);
        try SPOKE.setAccessPolicy(target, policy) {}
        catch (bytes memory reason) {
            _rethrowIfPanic(reason);
        }
    }

    function setPolicyAsOwner(uint256 targetSeed, uint256 policySeed) external {
        address target = _pickNode(targetSeed);
        address owner = SPOKE.policyOwners(target);
        if (owner == address(0)) return;
        address policy = _pickPolicyCandidate(target, policySeed);
        vm.prank(owner);
        try SPOKE.setAccessPolicy(target, policy) {}
        catch (bytes memory reason) {
            _rethrowIfPanic(reason);
        }
    }

    function clearPolicyAsOwner(uint256 targetSeed) external {
        address target = _pickNode(targetSeed);
        address owner = SPOKE.policyOwners(target);
        if (owner == address(0)) return;
        vm.prank(owner);
        try SPOKE.setAccessPolicy(target, address(0)) {}
        catch (bytes memory reason) {
            _rethrowIfPanic(reason);
        }
    }

    function nodeCount() external view returns (uint256) {
        return _nodes.length;
    }

    function nodeAt(uint256 index) external view returns (address) {
        return _nodes[index];
    }

    function _pickActor(uint256 seed) internal view returns (address) {
        return _actors[bound(seed, 0, _actors.length - 1)];
    }

    function _pickNode(uint256 seed) internal view returns (address) {
        return _nodes[bound(seed, 0, _nodes.length - 1)];
    }

    function _pickPolicyCandidate(address selfTarget, uint256 seed) internal view returns (address) {
        uint256 choice = bound(seed, 0, _nodes.length + 3);
        if (choice == 0) return address(0);
        if (choice == 1) return selfTarget;
        if (choice == 2) return address(SPOKE);
        if (choice == 3) return _actors[seed % _actors.length];
        return _nodes[choice - 4];
    }

    function _rethrowIfPanic(bytes memory reason) internal pure {
        if (reason.length >= 4 && bytes4(reason) == PANIC_SELECTOR) {
            revert("handler: unexpected Solidity Panic in DomainSpoke");
        }
    }
}

/// forge-config: default.isolate = false
contract DomainAccessControlInvariantTest is Test {
    uint256 internal constant POLICY_OWNERS_SLOT = 2;
    uint256 internal constant ACCESS_POLICIES_SLOT = 3;
    uint256 internal constant REGISTERED_POLICIES_SLOT = 8;

    AccessControlHandler internal handler;
    DomainSpoke internal spoke;

    function setUp() public {
        handler = new AccessControlHandler();
        spoke = handler.SPOKE();

        bytes4[] memory selectors = new bytes4[](9);
        selectors[0] = AccessControlHandler.deployViaSpoke.selector;
        selectors[1] = AccessControlHandler.deployConstructorPolicy.selector;
        selectors[2] = AccessControlHandler.deployConstructorSelfRegistering.selector;
        selectors[3] = AccessControlHandler.deployPlainUnclaimed.selector;
        selectors[4] = AccessControlHandler.deferredOptInAsPolicy.selector;
        selectors[5] = AccessControlHandler.deferredRegisterAsTarget.selector;
        selectors[6] = AccessControlHandler.setPolicyAsActor.selector;
        selectors[7] = AccessControlHandler.setPolicyAsOwner.selector;
        selectors[8] = AccessControlHandler.clearPolicyAsOwner.selector;
        targetSelector(FuzzSelector({addr: address(handler), selectors: selectors}));
        targetContract(address(handler));
    }

    /// @notice Role separation and non-bypass invariant:
    /// 1. No contract is both a `registeredPolicies` opt-in policy and an owned target (`policyOwners != 0`).
    /// 2. Every distinct referenced policy `v != a` (`accessPolicies[a] == v != 0`) has opted in via
    ///    `registerPolicy`, has no `policyOwner`, and has no `accessPolicy` of its own.
    function invariant_disjointRolesAndNoProtectedPolicyBypass() public view {
        assertFalse(spoke.registeredPolicies(address(spoke)), "spoke must never be a registered policy");

        uint256 n = handler.nodeCount();
        for (uint256 i = 0; i < n; i++) {
            address a = handler.nodeAt(i);
            address owner = spoke.policyOwners(a);
            address v = spoke.accessPolicies(a);
            bool isPolicy = spoke.registeredPolicies(a);

            assertFalse(owner != address(0) && isPolicy, "role mutual exclusion violated");

            bytes32 ownerSlot = keccak256(abi.encode(a, POLICY_OWNERS_SLOT));
            assertEq(vm.load(address(spoke), ownerSlot), bytes32(uint256(uint160(owner))));
            bytes32 policySlot = keccak256(abi.encode(a, ACCESS_POLICIES_SLOT));
            assertEq(vm.load(address(spoke), policySlot), bytes32(uint256(uint160(v))));
            bytes32 regSlot = keccak256(abi.encode(a, REGISTERED_POLICIES_SLOT));
            assertEq(uint256(vm.load(address(spoke), regSlot)), isPolicy ? 1 : 0);

            if (v == address(0)) continue;

            assertTrue(v.code.length > 0, "installed policy must have code");
            assertTrue(v != address(spoke), "spoke cannot be a policy");
            assertTrue(owner != address(0), "protected contract must have a policy owner");
            assertFalse(isPolicy, "protected contract must not be a registered shared policy");

            if (v != a) {
                assertTrue(spoke.registeredPolicies(v), "external policy must have opted in via registerPolicy");
                assertEq(spoke.policyOwners(v), address(0), "external policy must not have a policy owner");
                assertEq(spoke.accessPolicies(v), address(0), "external policy must not have its own access policy");
            }
        }
    }
}
