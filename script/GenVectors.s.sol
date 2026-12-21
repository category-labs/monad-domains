// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.24;

import {Script, console} from "forge-std/Script.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {InputQueue} from "../src/libraries/InputQueue.sol";
import {MessageLib} from "../src/libraries/MessageLib.sol";
import {EncryptionConfig, EncryptionScheme} from "../src/libraries/EncryptionConfig.sol";
import {MerkleTreeLib} from "../test/helpers/MerkleTreeLib.sol";
import {DomainHub} from "../src/DomainHub.sol";

/// @notice Prints the conformance vectors `offchain/test/conformance.test.ts` pins: message
/// hashes, merkle roots and proofs, the domain message ID and the EIP-712 state transition and
/// allowlist update digests of a hub deployed at a known chain id, and the slot of an input
/// queue's state. Run with `forge script script/GenVectors.s.sol`.
contract GenVectors is Script {
    uint64 internal constant VECTOR_CHAIN_ID = 31337;
    uint64 internal constant VECTOR_DOMAIN = 7777;
    uint64 internal constant VECTOR_BLOCK = 10;

    function run() external {
        bytes32[] memory leaves = new bytes32[](5);
        for (uint256 i = 0; i < 5; i++) {
            MessageLib.Message memory m = MessageLib.Message({
                sourceChainId: 1,
                destinationChainId: VECTOR_DOMAIN,
                from: address(uint160(0x1000 + i)),
                to: address(uint160(0x2000 + i)),
                data: MessageLib.encodeTransfer(
                    address(uint160(0x3000 + i)), address(uint160(0x4000 + i)), (i + 1) * 1e18
                ),
                nonce: i
            });
            leaves[i] = MessageLib.hashMessage(m);
            console.log("leaf", i);
            console.logBytes32(leaves[i]);
        }
        for (uint256 n = 1; n <= 5; n++) {
            bytes32[] memory sub = new bytes32[](n);
            for (uint256 i = 0; i < n; i++) {
                sub[i] = leaves[i];
            }
            console.log("root n=", n);
            console.logBytes32(MerkleTreeLib.root(sub));
        }
        for (uint256 i = 0; i < 5; i++) {
            bytes32[] memory proof = MerkleTreeLib.getProof(leaves, i);
            console.log("proof for leaf", i, "len", proof.length);
            for (uint256 j = 0; j < proof.length; j++) {
                console.logBytes32(proof[j]);
            }
        }

        // EIP-712 state transition digest: a fresh hub (stateNonce 0) at a fixed chain id,
        // attesting block 10 with the root of all five leaves as the anchor.
        vm.chainId(VECTOR_CHAIN_ID);
        bytes memory initialization = abi.encodeCall(DomainHub.initialize, (msg.sender));
        DomainHub hub = DomainHub(address(new ERC1967Proxy(address(new DomainHub()), initialization)));
        bytes32 blockHash = keccak256("block hash");
        bytes32 anchor = MerkleTreeLib.root(leaves);
        console.log("hub chain id", VECTOR_CHAIN_ID);
        console.log("hub address");
        console.logAddress(address(hub));
        console.log("digest domain", VECTOR_DOMAIN, "block", VECTOR_BLOCK);
        console.log("digest block hash");
        console.logBytes32(blockHash);
        console.log("digest anchor");
        console.logBytes32(anchor);
        console.log("stateTransitionDigest");
        console.logBytes32(hub.stateTransitionDigest(VECTOR_DOMAIN, VECTOR_BLOCK, blockHash, anchor));

        // Domain message IDs (anchor leaves): a withdrawal-shaped message to the L1 and a sealed
        // envelope to another domain.
        MessageLib.DomainMessage memory message = MessageLib.DomainMessage({
            sourceChainId: VECTOR_DOMAIN,
            destinationChainId: VECTOR_CHAIN_ID,
            from: address(0x1000),
            to: address(0x2000),
            salt: bytes32(uint256(1)),
            sourceNonce: 3,
            data: MessageLib.encodeTransfer(address(0x3000), address(0x4000), 1e18)
        });
        console.log("hashDomainMessage (to the L1)");
        console.logBytes32(MessageLib.hashDomainMessage(message, VECTOR_CHAIN_ID, address(hub)));
        message.destinationChainId = 8888;
        message.from = address(0);
        message.to = address(0);
        message.salt = bytes32(0);
        message.data = hex"04c0ffee";
        console.log("hashDomainMessage (to a domain)");
        console.logBytes32(MessageLib.hashDomainMessage(message, VECTOR_CHAIN_ID, address(hub)));

        // Plaintext of a sealed envelope.
        console.log("keccak256(encodePlaintext(0x1000, 0x2000, 0x1234))");
        console.logBytes32(keccak256(MessageLib.encodePlaintext(address(0x1000), address(0x2000), hex"1234")));

        // Payload of the hub's encryption config message.
        console.log(
            "keccak256(encodeEncryptionConfig(8888, 2, (HPKE_X25519_HKDF_SHA256_AES_128_GCM, keccak256('encryption public key'))))"
        );
        console.logBytes32(
            keccak256(
                MessageLib.encodeEncryptionConfig(
                    8888,
                    2,
                    EncryptionConfig({
                        scheme: EncryptionScheme.HPKE_X25519_HKDF_SHA256_AES_128_GCM,
                        publicKey: abi.encodePacked(keccak256("encryption public key"))
                    })
                )
            )
        );

        // Payload and EIP-712 digest of an allowlist update.
        address[] memory added = new address[](2);
        added[0] = address(0x1000);
        added[1] = address(0x2000);
        address[] memory removed = new address[](1);
        removed[0] = address(0x3000);
        MessageLib.AllowlistUpdate memory update = MessageLib.AllowlistUpdate({
            nonce: 3, list: MessageLib.Allowlist.Deployers, enforced: true, added: added, removed: removed
        });
        console.log("keccak256(encodeAllowlistUpdate(3, Deployers, true, [0x1000, 0x2000], [0x3000]))");
        console.logBytes32(keccak256(MessageLib.encodeAllowlistUpdate(update)));
        console.log("allowlistUpdateDigest of that update for domain", VECTOR_DOMAIN);
        console.logBytes32(hub.allowlistUpdateDigest(VECTOR_DOMAIN, update));

        // Slot of the state word of a domain's input queue.
        console.log("input queue state slot of domain", VECTOR_DOMAIN);
        console.logBytes32(bytes32(InputQueue.base(VECTOR_DOMAIN) + InputQueue.STATE));
    }
}
