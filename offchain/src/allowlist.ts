import { hashTypedData, parseAbi, serializeSignature, type Hex } from "viem";
import { privateKeyToAddress, sign } from "viem/accounts";
import { hubTypedDataDomain } from "./checkpoint.js";
import type { AllowlistUpdate, MessageContext } from "./message.js";

/**
 * Validator-side approval of an allowlist update. The validators of a domain sign the update at
 * the hub's next allowlist nonce; anyone submits a quorum of the signatures with
 * `updateAllowlist`, and the hub sends the update to the domain's spoke.
 */

export const HUB_ALLOWLIST_ABI = parseAbi([
  "function allowlistNonces(uint64 domainChainId) view returns (uint256)",
  "function allowlistUpdateDigest(uint64 domainChainId, (uint256 nonce, uint8 list, bool enforced, address[] accounts, bool allowed) update) view returns (bytes32)",
  "function updateAllowlist(uint64 domainChainId, (uint256 nonce, uint8 list, bool enforced, address[] accounts, bool allowed) update, bytes[] signatures) payable",
]);

export const SPOKE_ALLOWLIST_ABI = parseAbi([
  "function allowlists(uint8 list, address account) view returns (bool)",
  "function allowlistEnforced(uint8 list) view returns (bool)",
  "function nextAllowlistNonce() view returns (uint256)",
  "function isAllowed(uint8 list, address account) view returns (bool)",
]);

export const ALLOWLIST_UPDATE_TYPES = {
  AllowlistUpdate: [
    { name: "domainChainId", type: "uint64" },
    { name: "nonce", type: "uint256" },
    { name: "list", type: "uint8" },
    { name: "enforced", type: "bool" },
    { name: "accounts", type: "address[]" },
    { name: "allowed", type: "bool" },
  ],
} as const;

/** Byte-identical to `DomainHub.allowlistUpdateDigest`. */
export function allowlistUpdateDigest(context: MessageContext, domainChainId: bigint, update: AllowlistUpdate): Hex {
  return hashTypedData({
    domain: hubTypedDataDomain(context),
    types: ALLOWLIST_UPDATE_TYPES,
    primaryType: "AllowlistUpdate",
    message: { domainChainId, ...update },
  });
}

/** Signatures of `validatorKeys` over `digest`, in the order `updateAllowlist` takes them: by signer address. */
export async function signAllowlistUpdate(validatorKeys: readonly Hex[], digest: Hex): Promise<Hex[]> {
  const keys = [...validatorKeys].sort((a, b) =>
    BigInt(privateKeyToAddress(a)) < BigInt(privateKeyToAddress(b)) ? -1 : 1,
  );
  return Promise.all(keys.map(async (privateKey) => serializeSignature(await sign({ hash: digest, privateKey }))));
}
