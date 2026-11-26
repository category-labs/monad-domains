// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {IERC7751} from "@openzeppelin/contracts/interfaces/IERC7751.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {SafeCast} from "@openzeppelin/contracts/utils/math/SafeCast.sol";
import {IDomainHub, IDomainSpoke} from "../src/interfaces/IDomain.sol";
import {IDomainAccessControl} from "../src/interfaces/IDomainAccessControl.sol";
import {IDomainBridge} from "../src/interfaces/IDomainBridge.sol";
import {IL1Bridge} from "../src/interfaces/IL1Bridge.sol";
import {DomainAccessRules} from "../src/access/DomainAccessRules.sol";
import {BridgedERC20} from "../src/bridge/BridgedERC20.sol";

/// @notice Guards selector parity across errors declared on multiple interfaces or contracts, and
/// against the external OpenZeppelin signatures mirrored by our interfaces and off-chain ABIs.
contract ErrorInterfacesTest is Test {
    function test_sharedErrorSelectorsMatchAcrossInterfacesAndContracts() public pure {
        bytes4 unauthorized = IDomainAccessControl.Unauthorized.selector;
        assertEq(IL1Bridge.Unauthorized.selector, unauthorized);
        assertEq(IDomainBridge.Unauthorized.selector, unauthorized);
        assertEq(DomainAccessRules.Unauthorized.selector, unauthorized);
        assertEq(BridgedERC20.Unauthorized.selector, unauthorized);

        bytes4 zeroAddress = IDomainHub.ZeroAddress.selector;
        assertEq(IDomainAccessControl.ZeroAddress.selector, zeroAddress);
        assertEq(IL1Bridge.ZeroAddress.selector, zeroAddress);
        assertEq(IDomainBridge.ZeroAddress.selector, zeroAddress);
        assertEq(DomainAccessRules.ZeroAddress.selector, zeroAddress);

        assertEq(IL1Bridge.ZeroAmount.selector, IDomainBridge.ZeroAmount.selector);

        bytes4 wrongSourceChain = IDomainSpoke.WrongSourceChain.selector;
        assertEq(IL1Bridge.WrongSourceChain.selector, wrongSourceChain);
        assertEq(IDomainBridge.WrongSourceChain.selector, wrongSourceChain);

        assertEq(IDomainHub.SameDomain.selector, IDomainSpoke.SameDomain.selector);
        assertEq(IDomainHub.NotFailedMessage.selector, IDomainSpoke.NotFailedMessage.selector);
        assertEq(IDomainHub.RetryFailed.selector, IDomainSpoke.RetryFailed.selector);
        assertEq(IDomainHub.NoEncryptionPubKey.selector, IDomainSpoke.NoEncryptionPubKey.selector);
    }

    function test_wrappedErrorMatchesErc7751() public pure {
        assertEq(IDomainHub.WrappedError.selector, IERC7751.WrappedError.selector);
        assertEq(IDomainSpoke.WrappedError.selector, IERC7751.WrappedError.selector);
    }

    function test_offchainMirroredOpenZeppelinErrorsMatchLibrarySelectors() public pure {
        assertEq(ECDSA.ECDSAInvalidSignature.selector, bytes4(keccak256("ECDSAInvalidSignature()")));
        assertEq(ECDSA.ECDSAInvalidSignatureLength.selector, bytes4(keccak256("ECDSAInvalidSignatureLength(uint256)")));
        assertEq(ECDSA.ECDSAInvalidSignatureS.selector, bytes4(keccak256("ECDSAInvalidSignatureS(bytes32)")));
        assertEq(
            SafeCast.SafeCastOverflowedUintDowncast.selector,
            bytes4(keccak256("SafeCastOverflowedUintDowncast(uint8,uint256)"))
        );
    }
}
