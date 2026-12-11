// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.24;

/// @notice Decides whether a call into a domain contract may run. A contract's policy owner
/// names one on the spoke with `setAccessPolicy`; the spoke forwards `canCall` to it.
interface IDomainAccessPolicy {
    /// @notice Verdict for one proposed call frame, evaluated without executing it.
    /// @param caller Effective msg.sender in the proposed execution frame.
    /// @param context Address whose storage/balance the code will use (address(this)).
    /// @param data Original calldata of the proposed call.
    /// @dev Reached through a static call within the client's stipend (50,000 gas for the
    /// whole check). The client denies any call the policy makes, so decide from storage and
    /// the arguments alone. Anything but a canonical ABI `true` denies.
    /// Policies operating on private state should require `msg.sender == SPOKE` so external
    /// callers cannot probe `canCall` directly with an arbitrary `caller`.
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

/// @notice Spoke side of access control: the policy owner of each deployed contract, the
/// policy it named, and its log- and code-access configuration. The spoke's `canCall` is what
/// the execution client queries before every call frame; log- and code-access storage slots are
/// read directly by the execution client and domain RPC.
interface IDomainAccessControl {
    /// @notice Governs whether a contract's bytecode may be inspected (`EXTCODE*`, `eth_getCode`)
    /// or borrowed into a foreign execution context (`DELEGATECALL`, `CALLCODE`, EIP-7702).
    enum CodeAccess {
        /// @notice Follows the call policy: code is private while `accessPolicies[target] != address(0)`,
        /// and public otherwise.
        Default,
        /// @notice Code is public: anyone may inspect and borrow `target`'s bytecode even while
        /// `target` has an access policy.
        Public,
        /// @notice Code is private: inspection and borrowing are restricted even when
        /// `accessPolicies[target] == address(0)`.
        Private
    }

    event ContractDeployed(address indexed target, address indexed deployer, address indexed policyOwner);
    event ContractRegistered(address indexed target, address indexed policyOwner);
    /// @notice A zero `policy` opens the contract to every caller.
    event AccessPolicySet(address indexed target, address indexed policy);
    event LogReaderSet(address indexed target, address indexed reader, bool allowed);
    event CodeAccessSet(address indexed target, CodeAccess access);
    event CodeReaderSet(address indexed target, address indexed reader, bool allowed);

    /// @notice Deploy using CREATE and assign a nonzero owner of the new contract's access policy.
    function deployContract(bytes calldata initCode, address policyOwner) external returns (address deployed);

    /// @notice Register the caller once, assigning its policy owner and initial policy together.
    function selfRegisterPolicy(address policyOwner, address initialPolicy) external;

    /// @notice Who may name each deployed contract's access policy.
    function policyOwners(address target) external view returns (address);

    /// @notice Policy-owner-only. Name the contract that decides calls into `target`, or the
    /// zero address to admit every caller. A nonzero policy must have code and, unless it is
    /// `target`, accept it.
    function setAccessPolicy(address target, address policy) external;

    /// @notice Policy deciding calls into each contract; zero admits every caller.
    function accessPolicies(address target) external view returns (address);

    /// @notice Verdict of the policy named for `context`; true without one.
    /// @dev Callable only by the execution client's synthetic self-call (`msg.sender == address(this)`).
    function canCall(address caller, address context, bytes calldata data) external view returns (bool);

    /// @notice Policy-owner-only. Grant or revoke `reader`'s read access to every log `target` emits.
    function setLogReader(address target, address reader, bool allowed) external;

    /// @notice Accounts besides the policy owner that may read every log of a contract.
    function logReaders(address target, address reader) external view returns (bool);

    /// @notice Policy-owner-only. Set the code-access mode of `target`.
    function setCodeAccess(address target, CodeAccess access) external;

    /// @notice Explicit code-access mode of `target`; defaults to `CodeAccess.Default`.
    function codeAccess(address target) external view returns (CodeAccess);

    /// @notice Policy-owner-only. Grant or revoke `reader`'s permission to inspect or borrow
    /// `target`'s bytecode when `target`'s code is private. Rejects the zero address.
    function setCodeReader(address target, address reader, bool allowed) external;

    /// @notice Accounts besides `target` itself and its policy owner that may inspect or borrow
    /// `target`'s bytecode when `target`'s code is private.
    function codeReaders(address target, address reader) external view returns (bool);

    /// @notice Whether `target`'s bytecode is currently private.
    function isCodePrivate(address target) external view returns (bool);

    /// @notice Whether `reader` may inspect or borrow `target`'s bytecode.
    function canReadCode(address reader, address target) external view returns (bool);
}
