// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.27;

import {IDomainAccessControl, IDomainAccessPolicy} from "../interfaces/IDomainAccessControl.sol";

/// @notice Example access policy: a rule table keyed by (target, selector), configured by each
/// target's policy owner on `SPOKE`. A selector without a rule is open. Approved readers of a
/// (target, selector) pass every rule. Only the spoke and a target's policy owner may ask
/// `canCall` about it, and only the policy owner may read its rules.
contract DomainAccessRules is IDomainAccessPolicy {
    error NotPolicyOwner();
    error NotPolicyOwnerOrSpoke();
    error ZeroSpoke();
    error NoSubjectArguments();

    enum AccessMode {
        // Every caller is allowed.
        Open,
        // Approved readers, and callers equal to one of the rule's listed address arguments.
        SubjectMatch,
        // Approved readers only.
        ReadersOnly
    }

    struct AccessRule {
        AccessMode mode;
        /// @dev SubjectMatch only: bit i set admits a caller equal to the address in calldata
        /// head word i (bytes 4 + 32i to 36 + 32i, one static address argument) of the first 16.
        uint16 subjectArguments;
    }

    event AccessControlSet(address indexed target, bytes4 indexed selector, AccessMode mode, uint16 subjectArguments);
    event ReaderAllowedSet(address indexed target, bytes4 indexed selector, address indexed reader, bool allowed);

    /// @notice Spoke whose `policyOwners` decide who may configure each target.
    IDomainAccessControl public immutable SPOKE;

    /// @dev Rule for each (target, selector); an unset rule is `Open`.
    mapping(address target => mapping(bytes4 selector => AccessRule rule)) internal _accessControl;
    /// @dev Callers admitted to a (target, selector) under any rule.
    mapping(address target => mapping(bytes4 selector => mapping(address reader => bool))) internal _approvedReaders;

    modifier onlyPolicyOwner(address target) {
        address policyOwner = SPOKE.policyOwners(target);
        require(policyOwner != address(0) && msg.sender == policyOwner, NotPolicyOwner());
        _;
    }

    constructor(IDomainAccessControl spoke) {
        require(address(spoke) != address(0), ZeroSpoke());
        SPOKE = spoke;
    }

    function setAccessControl(address target, bytes4 selector, AccessMode mode, uint16 subjectArguments)
        external
        onlyPolicyOwner(target)
    {
        require(mode != AccessMode.SubjectMatch || subjectArguments != 0, NoSubjectArguments());
        uint16 subjects = mode == AccessMode.SubjectMatch ? subjectArguments : 0;
        _accessControl[target][selector] = AccessRule({mode: mode, subjectArguments: subjects});
        emit AccessControlSet(target, selector, mode, subjects);
    }

    function setReaderAllowed(address target, bytes4 selector, address reader, bool allowed)
        external
        onlyPolicyOwner(target)
    {
        _approvedReaders[target][selector][reader] = allowed;
        emit ReaderAllowedSet(target, selector, reader, allowed);
    }

    /// @notice Rule for (`target`, `selector`); an unset rule is `Open`. Readable by the target's
    /// policy owner only.
    function accessControl(address target, bytes4 selector)
        external
        view
        onlyPolicyOwner(target)
        returns (AccessMode mode, uint16 subjectArguments)
    {
        AccessRule memory rule = _accessControl[target][selector];
        return (rule.mode, rule.subjectArguments);
    }

    /// @notice Whether `reader` passes every rule of (`target`, `selector`). Readable by the
    /// target's policy owner only.
    function approvedReaders(address target, bytes4 selector, address reader)
        external
        view
        onlyPolicyOwner(target)
        returns (bool)
    {
        return _approvedReaders[target][selector][reader];
    }

    /// @inheritdoc IDomainAccessPolicy
    /// @dev Accepts every target.
    function acceptPolicyTarget(address, address) external pure returns (bytes4) {
        return IDomainAccessPolicy.acceptPolicyTarget.selector;
    }

    /// @inheritdoc IDomainAccessPolicy
    /// @dev Applies the rule stored for `context` and the calldata selector; no rule means allow.
    /// Answers only the spoke and `context`'s policy owner. The spoke is compared first, since
    /// the client denies any call a policy makes during an access check, the owner lookup's too.
    function canCall(address caller, address context, bytes calldata data) external view returns (bool) {
        require(msg.sender == address(SPOKE) || msg.sender == SPOKE.policyOwners(context), NotPolicyOwnerOrSpoke());
        bytes4 selector = data.length < 4 ? bytes4(0) : bytes4(data[:4]);
        AccessRule memory rule = _accessControl[context][selector];
        if (rule.mode == AccessMode.Open) return true;
        if (_approvedReaders[context][selector][caller]) return true;
        if (rule.mode == AccessMode.ReadersOnly) return false;

        // The caller must be the address in one of the rule's listed argument words. Listed
        // words are visited by increasing offset, so the first one the calldata does not reach
        // in full ends the scan. Every reached listed word must be a canonical ABI address,
        // rejected rather than truncated, even when another listed word already matched.
        bool matched;
        uint256 subjects = rule.subjectArguments;
        for (uint256 offset = 4; subjects != 0; (offset, subjects) = (offset + 32, subjects >> 1)) {
            if ((subjects & 1) == 0) continue;
            if (data.length < offset + 32) break;
            uint256 word;
            assembly ("memory-safe") {
                word := calldataload(add(data.offset, offset))
            }
            if (word > type(uint160).max) return false;
            // forge-lint: disable-next-line(unsafe-typecast)
            if (address(uint160(word)) == caller) matched = true;
        }
        return matched;
    }
}
