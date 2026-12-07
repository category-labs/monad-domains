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
  "function minAllowlistUpdateFee(uint256 dataLength, uint256 accounts) pure returns (uint256)",
  "function allowlistUpdateDigest(uint64 domainChainId, (uint256 nonce, uint8 list, bool enforced, address[] added, address[] removed) update) view returns (bytes32)",
  "function updateAllowlist(uint64 domainChainId, (uint256 nonce, uint8 list, bool enforced, address[] added, address[] removed) update, bytes[] signatures) payable",
  "error DomainNotRegistered(uint64 domainChainId)",
  "error AllowlistNonceMismatch(uint256 expected)",
  "error QuorumNotReached(uint256 quorum)",
  "error ECDSAInvalidSignature()",
  "error ECDSAInvalidSignatureLength(uint256 length)",
  "error ECDSAInvalidSignatureS(bytes32 s)",
  "error NotValidator(address signer)",
  "error SignersNotAscending()",
  "error DeliveryFeeTooLow(uint256 minFee)",
  "error DomainBlockGasLimitExceeded(uint256 gasSold, uint256 limit)",
  "error DomainBlockSizeLimitExceeded(uint256 words, uint256 limit)",
  "error InputQueueFull(uint256 wordsNeeded, uint256 wordsAvailable)",
  "error TooManyUnattestedPeriods(uint64 period, uint64 firstPeriod, uint8 maxUnattestedPeriods)",
]);

export const SPOKE_ALLOWLIST_ABI = parseAbi([
  "function allowlists(uint8 list, address account) view returns (bool)",
  "function allowlistEnforced(uint8 list) view returns (bool)",
  "function nextAllowlistNonce() view returns (uint256)",
  "function isAllowed(uint8 list, address account) view returns (bool)",
  "event AllowlistUpdated(uint8 indexed list, uint256 nonce, bool enforced, address[] added, address[] removed)",
  "error StaleAllowlistUpdate(uint256 nextNonce)",
]);

export const ALLOWLIST_UPDATE_TYPES = {
  AllowlistUpdate: [
    { name: "domainChainId", type: "uint64" },
    { name: "nonce", type: "uint256" },
    { name: "list", type: "uint8" },
    { name: "enforced", type: "bool" },
    { name: "added", type: "address[]" },
    { name: "removed", type: "address[]" },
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

/**
 * Signatures of `validatorKeys` over `digest`, in the order `updateAllowlist` takes them: by signer
 * address. A key given twice is rejected, as the hub would reject its second signature.
 */
export async function signAllowlistUpdate(validatorKeys: readonly Hex[], digest: Hex): Promise<Hex[]> {
  const signers = validatorKeys.map((privateKey) => ({ privateKey, address: BigInt(privateKeyToAddress(privateKey)) }));
  if (new Set(signers.map(({ address }) => address)).size !== signers.length) {
    throw new Error("allowlist: duplicate validator key");
  }
  signers.sort((a, b) => (a.address < b.address ? -1 : 1));
  return Promise.all(
    signers.map(async ({ privateKey }) => serializeSignature(await sign({ hash: digest, privateKey }))),
  );
}
