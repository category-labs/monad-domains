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
    function canCall(address caller, address context, bytes calldata data) external view returns (bool);
}

/// @notice Spoke side of access control: the policy owner of each deployed contract, the
/// policy it named, and its log- and code-access configuration. The spoke's `canCall` is what
/// the execution client queries before every call frame; log- and code-access storage slots are
/// read directly by the execution client and domain RPC.
interface IDomainAccessControl is IDomainAccessPolicy {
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
    event CodeBorrowerSet(address indexed target, address indexed borrower, bool allowed);

    /// @notice `caller` may not make this call.
    error Unauthorized(address caller);
    /// @notice A required address is zero.
    error ZeroAddress();
    /// @notice The access policy address has no code.
    error PolicyHasNoCode();
    /// @notice An access policy cannot point to the spoke.
    error InvalidSelfPolicy();
    /// @notice The caller already has a policy owner.
    error AlreadyRegistered();
    /// @notice The constructor registered `registeredOwner`, which differs from the requested policy owner.
    error PolicyOwnerMismatch(address registeredOwner);
    /// @notice The contract creation failed, with `reason` as the constructor's revert data.
    /// `reason` is empty when the creation failed without revert data or left no code.
    error DeploymentFailed(bytes reason);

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
    /// zero address to admit every caller. A nonzero policy must have code. Verify a policy
    /// before naming it: it decides the target's access.
    function setAccessPolicy(address target, address policy) external;

    /// @notice Policy deciding calls into each contract; zero admits every caller.
    function accessPolicies(address target) external view returns (address);

    /// @notice Policy-owner-only. Grant or revoke `reader`'s read access, enforced by the
    /// domain RPC, to every log `target` emits.
    function setLogReader(address target, address reader, bool allowed) external;

    /// @notice Accounts besides the policy owner that may read every log of a contract.
    function logReaders(address target, address reader) external view returns (bool);

    /// @notice Policy-owner-only. Set the code-access mode of `target`, governing bytecode
    /// inspection (`EXTCODE*`, `eth_getCode`) and borrowing (`DELEGATECALL`, `CALLCODE`, EIP-7702).
    function setCodeAccess(address target, CodeAccess access) external;

    /// @notice Explicit code-access mode of `target`; defaults to `CodeAccess.Default`.
    function codeAccess(address target) external view returns (CodeAccess);

    /// @notice Policy-owner-only. Grant or revoke `reader`'s permission to inspect `target`'s
    /// bytecode (`EXTCODE*`, `eth_getCode`) when `target`'s code is private.
    /// @dev Rejects the zero address.
    function setCodeReader(address target, address reader, bool allowed) external;

    /// @notice Accounts besides `target` itself and its policy owner that may inspect `target`'s
    /// bytecode when `target`'s code is private.
    function codeReaders(address target, address reader) external view returns (bool);

    /// @notice Policy-owner-only. Grant or revoke `borrower`'s permission to execute `target`'s
    /// bytecode in `borrower`'s own storage context (`DELEGATECALL`, `CALLCODE`, EIP-7702) when
    /// `target`'s code is private.
    /// @dev Rejects the zero address.
    function setCodeBorrower(address target, address borrower, bool allowed) external;

    /// @notice Foreign execution contexts (`msg.recipient != target`) allowed to borrow `target`'s
    /// bytecode when `target`'s code is private.
    function codeBorrowers(address target, address borrower) external view returns (bool);

    /// @notice Whether `target`'s bytecode is currently private (restricted for inspection and
    /// borrowing).
    /// @dev True when `codeAccess[target] == CodeAccess.Private`, or when
    /// `codeAccess[target] == CodeAccess.Default` and `accessPolicies[target] != address(0)`.
    function isCodePrivate(address target) external view returns (bool);

    /// @notice Whether `reader` may inspect `target`'s bytecode (`EXTCODE*`, `eth_getCode`).
    /// @dev Reference predicate mirroring the execution client and domain RPC's direct storage checks:
    /// allowed when `reader == target` (self-inspection), when `target`'s code is public, when
    /// `reader == policyOwners[target]` (if nonzero), or when `codeReaders[target][reader]` is true.
    function canReadCode(address reader, address target) external view returns (bool);

    /// @notice Whether `borrower` (the frame's `msg.recipient`) may execute `target`'s bytecode
    /// (`msg.code_address`) via `DELEGATECALL`, `CALLCODE`, or EIP-7702 delegation.
    /// @dev Reference predicate mirroring the execution client's direct storage check: allowed when
    /// `borrower == target`, when `target`'s code is public, or when `codeBorrowers[target][borrower]`
    /// is true.
    function canBorrowCode(address borrower, address target) external view returns (bool);
}
