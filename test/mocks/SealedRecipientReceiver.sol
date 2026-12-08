// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.24;

import {IDomainMessageReceiver} from "../../src/interfaces/IDomainMessageReceiver.sol";
import {IDomainEncryption, DOMAIN_ENCRYPTION_PRECOMPILE} from "../../src/interfaces/IDomainEncryption.sol";

/// @dev Receiver for a message carrying an amount in plaintext and a recipient sealed for this
/// contract, as a bridge hiding its recipient would. It reads the amount as it is and opens only
/// the recipient. Used by `DomainEncryption.t.sol` and by the e2e script, against a real client.
contract SealedRecipientReceiver is IDomainMessageReceiver {
    /// @dev The application context the recipient is sealed under.
    bytes public constant APP_CONTEXT = "recipient";
    address public immutable spoke;
    uint256 public amount;
    address public recipient;

    constructor(address spoke_) {
        spoke = spoke_;
    }

    function onDomainMessage(uint64, address, bytes calldata data) external {
        require(msg.sender == spoke, "Receiver: not spoke");
        (uint256 amount_, bytes memory sealedRecipient) = abi.decode(data, (uint256, bytes));
        bytes memory opened = IDomainEncryption(DOMAIN_ENCRYPTION_PRECOMPILE).unseal(sealedRecipient, APP_CONTEXT);
        amount = amount_;
        recipient = abi.decode(opened, (address));
    }
}
