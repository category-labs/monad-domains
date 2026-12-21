import {
  decodeAbiParameters,
  encodeAbiParameters,
  encodePacked,
  keccak256,
  parseAbiParameters,
  stringToHex,
  type Address,
  type Hex,
} from "viem";
import type { EncryptionConfig } from "./encryption.js";

export const DOMAIN_MESSAGE_PARAMS = parseAbiParameters(
  "(uint64 sourceChainId, uint64 destinationChainId, address from, address to, uint256 sourceNonce, bytes32 salt, bytes data) message",
);

export interface MessageContext {
  l1ChainId: bigint;
  hub: Address;
}

/**
 * A domain-origin envelope. Bound for the L1, `from`, `to` and `data` are the sender, target and
 * payload. Bound for another domain, `from`, `to` and `salt` are zero and `data` is
 * `encodePlaintext(from, to, data)` sealed to that domain's encryption config.
 */
export interface DomainMessage {
  sourceChainId: bigint;
  destinationChainId: bigint;
  from: Address;
  to: Address;
  sourceNonce: bigint;
  salt: Hex;
  data: Hex;
}

/** Mirrors `MessageLib.DOMAIN_MESSAGE_V1_TAG`. */
export const DOMAIN_MESSAGE_V1_TAG = keccak256(stringToHex("monad.domains.domain-message.v1"));

export function hashDomainMessage(message: DomainMessage, context: MessageContext): Hex {
  return keccak256(
    encodeAbiParameters(
      parseAbiParameters("bytes32, uint256, address, uint64, uint64, address, address, uint256, bytes32, bytes32"),
      [
        DOMAIN_MESSAGE_V1_TAG,
        context.l1ChainId,
        context.hub,
        message.sourceChainId,
        message.destinationChainId,
        message.from,
        message.to,
        message.sourceNonce,
        message.salt,
        keccak256(message.data),
      ],
    ),
  );
}

export function encodeDomainMessage(message: DomainMessage): Hex {
  return encodeAbiParameters(DOMAIN_MESSAGE_PARAMS, [message]);
}

export function decodeDomainMessage(data: Hex): DomainMessage {
  const [message] = decodeAbiParameters(DOMAIN_MESSAGE_PARAMS, data);
  if (encodeDomainMessage(message).toLowerCase() !== data.toLowerCase()) {
    throw new Error("routing: non-canonical envelope");
  }
  return message;
}

/** What a domain-bound envelope seals. Mirrors the arguments of `MessageLib.encodePlaintext`. */
export interface MessagePlaintext {
  from: Address;
  to: Address;
  data: Hex;
}

const PLAINTEXT_PARAMS = parseAbiParameters("address from, address to, bytes data");

/** Mirrors `MessageLib.encodePlaintext`. */
export function encodePlaintext(plaintext: MessagePlaintext): Hex {
  return encodeAbiParameters(PLAINTEXT_PARAMS, [plaintext.from, plaintext.to, plaintext.data]);
}

/** Decodes a plaintext produced by `encodePlaintext`, as the destination client does. */
export function decodePlaintext(plaintext: Hex): MessagePlaintext {
  const [from, to, data] = decodeAbiParameters(PLAINTEXT_PARAMS, plaintext);
  return { from, to, data };
}

const ENCRYPTION_CONFIG_PARAMS = parseAbiParameters(
  "uint64 domainChainId, uint32 keyId, uint8 scheme, bytes publicKey",
);

/** Mirrors `MessageLib.encodeEncryptionConfig`: the payload of the hub's encryption config message to a spoke. */
export function encodeEncryptionConfig(domainChainId: bigint, config: EncryptionConfig): Hex {
  return encodeAbiParameters(ENCRYPTION_CONFIG_PARAMS, [domainChainId, config.keyId, config.scheme, config.publicKey]);
}

/** Mirrors `MessageLib.decodeEncryptionConfig`. */
export function decodeEncryptionConfig(data: Hex): { domainChainId: bigint; config: EncryptionConfig } {
  const [domainChainId, keyId, scheme, publicKey] = decodeAbiParameters(ENCRYPTION_CONFIG_PARAMS, data);
  return { domainChainId, config: { keyId, scheme, publicKey } };
}

/** Mirrors `MessageLib.Allowlist`. */
export const Allowlist = { Senders: 0, Deployers: 1 } as const;
export type Allowlist = (typeof Allowlist)[keyof typeof Allowlist];

/** Mirrors `MessageLib.AllowlistUpdate`: one change to an allowlist, as the domain's validators sign it. */
export interface AllowlistUpdate {
  nonce: bigint;
  list: Allowlist;
  enforced: boolean;
  added: readonly Address[];
  /** Applied after `added`: an account in both arrays ends up off the list. */
  removed: readonly Address[];
}

/** Mirrors `MessageLib.ALLOWLIST_UPDATE_TAG`: the first word of an allowlist update payload. */
export const ALLOWLIST_UPDATE_TAG = 1n << 64n;

const ALLOWLIST_UPDATE_PARAMS = parseAbiParameters(
  "uint256 tag, (uint256 nonce, uint8 list, bool enforced, address[] added, address[] removed) update",
);

/** Mirrors `MessageLib.encodeAllowlistUpdate`: the payload of the hub's allowlist update message to a spoke. */
export function encodeAllowlistUpdate(update: AllowlistUpdate): Hex {
  return encodeAbiParameters(ALLOWLIST_UPDATE_PARAMS, [ALLOWLIST_UPDATE_TAG, update]);
}

/** Mirrors `MessageLib.decodeAllowlistUpdate`, and rejects a payload that does not start with the tag. */
export function decodeAllowlistUpdate(data: Hex): AllowlistUpdate {
  const [tag, update] = decodeAbiParameters(ALLOWLIST_UPDATE_PARAMS, data);
  if (tag !== ALLOWLIST_UPDATE_TAG) throw new Error("allowlist: not an allowlist update");
  const { list } = update;
  if (list !== Allowlist.Senders && list !== Allowlist.Deployers) throw new Error(`allowlist: unknown list ${list}`);
  return { ...update, list };
}

/**
 * The delivery a forwarded envelope becomes on its destination, under the nonce the destination
 * queue assigned. The envelope is sealed, so the caller supplies the plaintext.
 */
export function domainDeliveryEnvelope(
  message: DomainMessage,
  deliveryNonce: bigint,
  plaintext: MessagePlaintext,
): Message {
  return {
    sourceChainId: message.sourceChainId,
    destinationChainId: message.destinationChainId,
    from: plaintext.from,
    to: plaintext.to,
    data: plaintext.data,
    nonce: deliveryNonce,
  };
}

/**
 * L1 delivery envelope (including hub forwarding). Mirrors `MessageLib.Message`;
 * `hashMessage` must produce byte-identical results to the Solidity implementation.
 */
export interface Message {
  sourceChainId: bigint;
  destinationChainId: bigint;
  from: Address;
  to: Address;
  data: Hex;
  nonce: bigint;
}

/** `keccak256(abi.encodePacked(sourceChainId, destinationChainId, from, to, keccak256(data), nonce))`. */
export function hashMessage(message: Message): Hex {
  return keccak256(
    encodePacked(
      ["uint64", "uint64", "address", "address", "bytes32", "uint256"],
      [
        message.sourceChainId,
        message.destinationChainId,
        message.from,
        message.to,
        keccak256(message.data),
        message.nonce,
      ],
    ),
  );
}

const TRANSFER_PARAMS = [
  { name: "recipient", type: "address" },
  { name: "l1Token", type: "address" },
  { name: "amount", type: "uint256" },
] as const;

/** Token bridge payload carried in `Message.data`. Mirrors `MessageLib.encodeTransfer`. */
export function encodeTransfer(recipient: Address, l1Token: Address, amount: bigint): Hex {
  return encodeAbiParameters(TRANSFER_PARAMS, [recipient, l1Token, amount]);
}

/** Mirrors `MessageLib.decodeTransfer`. */
export function decodeTransfer(data: Hex): { recipient: Address; l1Token: Address; amount: bigint } {
  const [recipient, l1Token, amount] = decodeAbiParameters(TRANSFER_PARAMS, data);
  return { recipient, l1Token, amount };
}
