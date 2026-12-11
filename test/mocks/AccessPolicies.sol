// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.24;

import {IDomainAccessPolicy} from "../../src/interfaces/IDomainAccessControl.sol";

/// @notice Accepts every target that names it.
abstract contract AcceptingPolicy is IDomainAccessPolicy {
    function acceptPolicyTarget(address, address) external pure returns (bytes4) {
        return IDomainAccessPolicy.acceptPolicyTarget.selector;
    }
}

/// @notice Answers the same verdict to every question.
contract ConstantPolicy is AcceptingPolicy {
    bool public immutable VERDICT;

    constructor(bool verdict) {
        VERDICT = verdict;
    }

    function canCall(address, address, bytes calldata) external view returns (bool) {
        return VERDICT;
    }
}

/// @notice Admits only the exact calldata given at construction.
contract CalldataPolicy is AcceptingPolicy {
    bytes32 private immutable CALLDATA_HASH;

    constructor(bytes memory query) {
        CALLDATA_HASH = keccak256(query);
    }

    function canCall(address, address, bytes calldata) external view returns (bool) {
        return keccak256(msg.data) == CALLDATA_HASH;
    }
}

/// @notice Misbehaves in the way chosen at construction. The spoke must deny for every variant.
contract BrokenPolicy {
    enum Fault {
        Reverts,
        RunsOutOfGas,
        ReturnsTwo,
        ReturnsTwoWords,
        ReturnsNothing,
        ReturnsLongBuffer,
        WritesState
    }

    Fault public immutable FAULT;
    uint256 public writes;

    constructor(Fault fault) {
        FAULT = fault;
    }

    function acceptPolicyTarget(address, address) external pure returns (bytes4) {
        return IDomainAccessPolicy.acceptPolicyTarget.selector;
    }

    /// @dev Same selector as `IDomainAccessPolicy.canCall`, deliberately not a view: the
    /// WritesState variant stores, which the spoke's static call forbids.
    function canCall(address, address, bytes calldata) external returns (bool) {
        if (FAULT == Fault.Reverts) revert("BrokenPolicy: no");
        if (FAULT == Fault.RunsOutOfGas) {
            assembly ("memory-safe") {
                for {} 1 {} {}
            }
        }
        if (FAULT == Fault.ReturnsTwo) {
            assembly ("memory-safe") {
                mstore(0, 2)
                return(0, 32)
            }
        }
        if (FAULT == Fault.ReturnsTwoWords) {
            assembly ("memory-safe") {
                mstore(0, 1)
                mstore(32, 0)
                return(0, 64)
            }
        }
        if (FAULT == Fault.ReturnsNothing) {
            assembly ("memory-safe") {
                return(0, 0)
            }
        }
        if (FAULT == Fault.ReturnsLongBuffer) {
            // A canonical true padded to a kilobyte: the length is wrong.
            bytes memory buffer = new bytes(1024);
            buffer[31] = 0x01;
            assembly ("memory-safe") {
                return(add(buffer, 32), mload(buffer))
            }
        }
        writes += 1;
        return true;
    }
}

/// @notice Not a policy: its fallback answers every call, `canCall` included, with a stored flag.
contract FlagFallback {
    bool internal flag;

    function setFlag(bool value) external {
        flag = value;
    }

    fallback(bytes calldata) external returns (bytes memory) {
        return abi.encode(flag);
    }
}

/// @notice Its own policy only: it has no `acceptPolicyTarget`.
contract SelfOnlyPolicy {
    function canCall(address, address, bytes calldata) external pure returns (bool) {
        return false;
    }
}

/// @notice Denies every call; accepts only the (target, setter) pairs approved on it.
contract SelectivePolicy is IDomainAccessPolicy {
    mapping(address target => mapping(address setter => bool approved)) public approvals;

    function approve(address target, address setter, bool approved) external {
        approvals[target][setter] = approved;
    }

    function canCall(address, address, bytes calldata) external pure returns (bool) {
        return false;
    }

    function acceptPolicyTarget(address target, address setter) external view returns (bytes4) {
        return approvals[target][setter] ? IDomainAccessPolicy.acceptPolicyTarget.selector : bytes4(0);
    }
}

/// @notice Misanswers `acceptPolicyTarget` in the way chosen at construction.
contract BrokenAcceptance {
    enum Fault {
        Reverts,
        ReturnsZero,
        ReturnsTrue,
        ReturnsAnotherSelector,
        ReturnsDirtySelector,
        ReturnsBareSelector,
        ReturnsTwoWords,
        ReturnsNothing,
        WritesState
    }

    Fault public immutable FAULT;
    uint256 public writes;

    constructor(Fault fault) {
        FAULT = fault;
    }

    /// @dev Not a view: the WritesState variant stores, which the spoke's static call forbids.
    function acceptPolicyTarget(address, address) external returns (bytes4) {
        bytes4 accepted = IDomainAccessPolicy.acceptPolicyTarget.selector;
        if (FAULT == Fault.Reverts) revert("BrokenAcceptance: no");
        if (FAULT == Fault.ReturnsZero) return bytes4(0);
        if (FAULT == Fault.ReturnsAnotherSelector) return IDomainAccessPolicy.canCall.selector;
        if (FAULT == Fault.ReturnsTrue) {
            assembly ("memory-safe") {
                mstore(0, 1)
                return(0, 32)
            }
        }
        if (FAULT == Fault.ReturnsDirtySelector) {
            // A bit set in the padding.
            assembly ("memory-safe") {
                mstore(0, or(accepted, 1))
                return(0, 32)
            }
        }
        if (FAULT == Fault.ReturnsBareSelector) {
            // Four bytes, unpadded.
            assembly ("memory-safe") {
                mstore(0, accepted)
                return(0, 4)
            }
        }
        if (FAULT == Fault.ReturnsTwoWords) {
            assembly ("memory-safe") {
                mstore(0, accepted)
                mstore(32, 0)
                return(0, 64)
            }
        }
        if (FAULT == Fault.ReturnsNothing) {
            assembly ("memory-safe") {
                return(0, 0)
            }
        }
        writes += 1;
        return accepted;
    }
}
