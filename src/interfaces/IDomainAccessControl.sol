// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.24;

import {MessageLib} from "../libraries/MessageLib.sol";

/// @notice Decides whether a call into a domain contract may run. A contract's policy owner
/// names one on the spoke with `setAccessPolicy`; the spoke forwards `canCall` to it.
interface IDomainAccessPolicy {
    /// @notice Verdict for one proposed call frame, evaluated without executing it.
    /// @param caller Effective msg.sender in the proposed execution frame.
    /// @param context Address whose policy is queried (`msg.recipient`, and also `msg.code_address`
    /// when a frame runs borrowed or delegated code).
    /// @param data Original calldata of the proposed call.
    /// @dev Reached through a static call within the client's stipend (50,000 gas for the
    /// whole check). The client denies any call the policy makes, so decide from storage and
    /// the arguments alone. Anything but a canonical ABI `true` denies.
    /// A policy is asked about every contract it accepted, so `context` is chosen by others too.
    function canCall(address caller, address context, bytes calldata data) external view returns (bool);

    /// @notice Asked by the spoke, in a static call, when `target` names this policy. A
    /// contract naming itself is not asked.
    /// @param target Contract being bound to this policy.
    /// @param setter Sender of the spoke call: `target`'s policy owner in `setAccessPolicy`,
    /// `target` itself in `selfRegisterPolicy`.
    /// @return This function's selector to accept; anything else, or a revert, refuses.
    function acceptPolicyTarget(address target, address setter) external view returns (bytes4);
}

/// @notice Spoke side of access control: the policy owner of each deployed contract and the
/// policy it named, and the domain's allowlists. The spoke's `canCall` is what the execution
/// client queries before every call frame.
interface IDomainAccessControl {
    event ContractDeployed(address indexed target, address indexed deployer, address indexed policyOwner);
    event ContractRegistered(address indexed target, address indexed policyOwner);
    /// @notice A zero `policy` opens the contract to every caller.
    event AccessPolicySet(address indexed target, address indexed policy);
    event LogReaderSet(address indexed target, address indexed reader, bool allowed);
    /// @notice An allowlist update the hub sent was applied.
    event AllowlistUpdated(
        MessageLib.Allowlist indexed list, uint256 nonce, bool enforced, address[] added, address[] removed
    );

    /// @notice `caller` may not make this call.
    error Unauthorized(address caller);
    /// @notice A required address is zero.
    error ZeroAddress();
    /// @notice The access policy address has no code.
    error PolicyHasNoCode();
    /// @notice An access policy cannot point to the spoke.
    error InvalidSelfPolicy();
    /// @notice `policy` did not accept the target through `acceptPolicyTarget`.
    error PolicyRejectedTarget(address policy);
    /// @notice The caller already has a policy owner.
    error AlreadyRegistered();
    /// @notice The constructor registered `registeredOwner`, which differs from the requested policy owner.
    error PolicyOwnerMismatch(address registeredOwner);
    /// @notice The contract creation failed, with `reason` as the constructor's revert data.
    /// `reason` is empty when the creation failed without revert data or left no code.
    error DeploymentFailed(bytes reason);
    /// @notice The allowlist update's nonce is below `nextNonce`: a later update was applied
    /// before it.
    error StaleAllowlistUpdate(uint256 nextNonce);

    /// @notice Deploy using CREATE and assign a nonzero owner of the new contract's access policy.
    /// @param initCode Creation bytecode including ABI-encoded constructor arguments.
    /// @param policyOwner Account authorized to name the contract's access policy.
    function deployContract(bytes calldata initCode, address policyOwner) external returns (address deployed);

    /// @notice Register the caller once, assigning its policy owner and initial policy together.
    /// @dev May be called during construction. Only the caller's address is registered.
    /// If used inside `deployContract`, both paths must name the same policy owner.
    /// @param policyOwner Nonzero account authorized to configure the caller's access policy and log readers.
    /// @param initialPolicy Policy to install immediately, or zero to admit every caller.
    function selfRegisterPolicy(address policyOwner, address initialPolicy) external;

    /// @notice Who may name each deployed contract's access policy.
    function policyOwners(address target) external view returns (address);

    /// @notice Policy-owner-only. Name the contract that decides calls into `target`, or the
    /// zero address to admit every caller. A nonzero policy must have code and, unless it is
    /// `target`, accept it. Verify a policy before naming it: it decides the target's access.
    function setAccessPolicy(address target, address policy) external;

    /// @notice Policy deciding calls into each contract; zero admits every caller.
    function accessPolicies(address target) external view returns (address);

    /// @notice Verdict of the policy named for `context`; true without one.
    /// @dev Enforces `msg.sender == address(this)` to match the execution client's synthetic
    /// self-call convention (RPC simulation additionally relies on authenticated caller binding).
    function canCall(address caller, address context, bytes calldata data) external view returns (bool);

    /// @notice Policy-owner-only. Grant or revoke `reader`'s read access, enforced by the
    /// domain RPC, to every log `target` emits.
    function setLogReader(address target, address reader, bool allowed) external;

    /// @notice Accounts besides the policy owner that may read every log of a contract.
    function logReaders(address target, address reader) external view returns (bool);

    // --- Allowlists ---
    //
    // Changed only by the hub's allowlist updates, which a quorum of the domain's validators
    // signs, and enforced by the execution client, which reads them from state.

    /// @notice Whether `account` is on `list`.
    function allowlists(MessageLib.Allowlist list, address account) external view returns (bool);

    /// @notice Whether `list` is enforced; a list that is not admits every account.
    function allowlistEnforced(MessageLib.Allowlist list) external view returns (bool);

    /// @notice Minimum nonce the next allowlist update may carry.
    function nextAllowlistNonce() external view returns (uint256);

    /// @notice Whether `list` admits `account`: it is not enforced, or the account is on it.
    function isAllowed(MessageLib.Allowlist list, address account) external view returns (bool);
}
